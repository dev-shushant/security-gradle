package com.apparmorx.rasp

import com.apparmorx.core.model.Status
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AndroidRaspCompatTest {
    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    @Test
    fun api24LegacySignerBranchAndEmptyUnavailableRuleWorkCorrectly() {
        val trusted = "release-signer".toByteArray()
        val trustedSet = setOf(sha256Hex(trusted))

        val legacyClear = AndroidPostureDetector.evaluateSignersForApi(
            sdkInt = 24,
            trusted = trustedSet,
            readModernSigners = { error("Must not read API 28 signingInfo on API 24") },
            readLegacySigners = { listOf(trusted) },
        )
        assertEquals(Status.CLEAR, legacyClear.status)

        val legacyTampered = AndroidPostureDetector.evaluateSignersForApi(
            sdkInt = 27,
            trusted = trustedSet,
            readModernSigners = { emptyList() },
            readLegacySigners = { listOf("attacker-cert".toByteArray()) },
        )
        assertEquals(Status.DETECTED, legacyTampered.status)

        val legacyEmpty = AndroidPostureDetector.evaluateSignersForApi(
            sdkInt = 25,
            trusted = trustedSet,
            readModernSigners = { emptyList() },
            readLegacySigners = { emptyList() },
        )
        assertEquals(Status.UNAVAILABLE, legacyEmpty.status)
    }

    @Test
    fun apkVerifierWorksWithoutAgpPolicyAssetForKmpFlutterAndReactNativeApps() {
        val dir = Files.createTempDirectory("apparmorx-rasp-apk").toFile()
        try {
            val cleanApk = File(dir, "standalone-kmp.apk")
            val validDex = AndroidApkVerifier.createSyntheticDex("dex-payload".toByteArray())
            ZipOutputStream(cleanApk.outputStream()).use { zos ->
                zos.putNextEntry(ZipEntry("classes.dex"))
                zos.write(validDex)
                zos.closeEntry()
                zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zos.write(byteArrayOf(0x03, 0x00, 0x08, 0x00))
                zos.closeEntry()
            }
            assertTrue(AndroidApkVerifier.verify(cleanApk, requireEmbeddedPolicyAsset = false))
            assertFalse(AndroidApkVerifier.verify(cleanApk, requireEmbeddedPolicyAsset = true))

            // Anti-repackaging marker fails even without embedded policy requirement
            val repackaged = File(dir, "repackaged.apk")
            ZipOutputStream(repackaged.outputStream()).use { zos ->
                zos.putNextEntry(ZipEntry("classes.dex"))
                zos.write(validDex)
                zos.closeEntry()
                zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zos.write(byteArrayOf(0x03, 0x00, 0x08, 0x00))
                zos.closeEntry()
                zos.putNextEntry(ZipEntry("apktool.yml"))
                zos.write("version: 2.9".toByteArray())
                zos.closeEntry()
            }
            assertFalse(AndroidApkVerifier.verify(repackaged, requireEmbeddedPolicyAsset = false))
        } finally {
            dir.deleteRecursively()
        }
    }
}
