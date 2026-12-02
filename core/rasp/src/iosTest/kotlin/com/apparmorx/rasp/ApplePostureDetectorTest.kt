@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package com.apparmorx.rasp

import com.apparmorx.core.model.EnforcementPolicy
import com.apparmorx.core.model.ProtectionState
import com.apparmorx.core.model.Status
import com.apparmorx.core.model.shouldKillOnConfirmedHooking
import platform.Foundation.NSFileManager
import platform.Foundation.NSTemporaryDirectory
import platform.Foundation.NSUUID
import platform.posix.chmod
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ApplePostureDetectorTest {
    @Test
    fun simulatorReportsRealDyldClearAndHonestUnavailableProbes() {
        val detector = ApplePostureDetector(clockMillis = { 50_000L })
        val evidence = detector.detect()
        val byId = evidence.associateBy { it.checkId }

        assertTrue(ApplePostureDetector.isSimulator())
        assertTrue(ApplePostureDetector.dyldImageCount() > 0)
        assertEquals(Status.CLEAR, byId["ios-dyld-injection"]?.status)
        assertEquals(Status.DETECTED, byId["ios-environment-simulator"]?.status)
        assertEquals(Status.UNAVAILABLE, byId["ios-jailbreak-fs"]?.status)
        assertEquals(Status.UNAVAILABLE, byId["ios-sandbox-integrity"]?.status)
        assertEquals(Status.UNAVAILABLE, byId["ios-macho-cryptid"]?.status)
        assertEquals(Status.UNAVAILABLE, byId["ios-signature"]?.status)
        assertEquals(Status.UNAVAILABLE, byId["ios-mach-exception-ports"]?.status)
        assertEquals(
            setOf("9JA89QQLNQ"),
            ApplePostureDetector.parseMobileProvisionTeamIds(
                "<?xml version=\"1.0\"?><plist><dict><key>TeamIdentifier</key><array><string>9JA89QQLNQ</string></array></dict></plist>",
            ),
        )
        assertFalse(
            ApplePostureDetector.applyOptInPtraceHardening(
                policy = EnforcementPolicy.DEFAULT.copy(antiPtraceHardening = true),
                debuggable = false,
            ),
        )
    }

    @Test
    fun injectedDyldImageRestrictsPostureAndRespectsHookingKillPolicy() {
        val detector = ApplePostureDetector(
            dyldImagesOverride = listOf(
                "/usr/lib/libSystem.B.dylib",
                "/Library/Frameworks/FridaGadget.dylib",
            ),
            clockMillis = { 60_000L },
        )
        val engine = RaspEngine(
            detectors = listOf(detector),
            requiredChecks = setOf("ios-dyld-injection"),
            clockMillis = { 60_000L },
        )

        val snapshot = engine.scan()
        val dyld = snapshot.evidence.first { it.checkId == "ios-dyld-injection" }
        assertEquals(Status.DETECTED, dyld.status)
        assertEquals(ProtectionState.RESTRICTED, engine.evaluatePosture(snapshot, 60_100L).state)

        // Default policy never terminates
        assertFalse(shouldKillOnConfirmedHooking(snapshot.evidence, EnforcementPolicy.DEFAULT, debuggable = false))
        // Debuggable build never terminates even when opted in
        val optIn = EnforcementPolicy.DEFAULT.copy(killOnConfirmedHooking = true)
        assertFalse(shouldKillOnConfirmedHooking(snapshot.evidence, optIn, debuggable = true))
        // Release build with explicit opt-in allows hooking termination
        assertTrue(shouldKillOnConfirmedHooking(snapshot.evidence, optIn, debuggable = false))
    }

    @Test
    fun directLstatPreservesDeniedAsUnavailableNeverClear() {
        val fm = NSFileManager.defaultManager
        val base = NSTemporaryDirectory().trimEnd('/') + "/apparmorx-ios-test-" + NSUUID().UUIDString()
        val lockedDir = "$base/locked"
        val childProbe = "$lockedDir/cydia_marker"
        val presentFile = "$base/present_marker"
        val absentFile = "$base/does_not_exist"

        assertTrue(fm.createDirectoryAtPath(lockedDir, withIntermediateDirectories = true, attributes = null, error = null))
        assertTrue(fm.createFileAtPath(presentFile, contents = null, attributes = null))

        try {
            assertEquals(Status.CLEAR, ApplePostureDetector.checkPathStatus(listOf(absentFile)))
            assertEquals(Status.DETECTED, ApplePostureDetector.checkPathStatus(listOf(absentFile, presentFile)))

            // Deny directory traversal so lstat returns EACCES -> must map to UNAVAILABLE
            assertEquals(0, chmod(lockedDir, 0u))
            assertEquals(Status.UNAVAILABLE, ApplePostureDetector.checkPathStatus(listOf(childProbe)))
        } finally {
            chmod(lockedDir, 0b111_101_101u) // 0755
            fm.removeItemAtPath(base, error = null)
        }
    }
}
