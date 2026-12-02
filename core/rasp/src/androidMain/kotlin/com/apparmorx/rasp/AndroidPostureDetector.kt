package com.apparmorx.rasp

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug
import android.security.NetworkSecurityPolicy
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import com.apparmorx.core.model.EvidenceItem
import com.apparmorx.core.model.PathCheck
import com.apparmorx.core.model.ProbeEngine
import com.apparmorx.core.model.Status
import com.apparmorx.core.model.isEmulatorFingerprint
import com.apparmorx.core.model.isVirtualSpacePath
import com.apparmorx.core.model.matchesIndicator
import com.apparmorx.core.model.probe
import com.apparmorx.core.model.rootPathStatus
import com.apparmorx.core.model.signerStatus
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.security.MessageDigest

/**
 * Decoupled Android RASP detector (API 24+) usable directly by KMP, Flutter, React Native, or
 * `:sdk` applications without AGP bytecode instrumentation.
 */
public class AndroidPostureDetector(
    private val context: Context,
    private val config: RaspConfig = RaspConfig(),
    private val nativeScan: (Long) -> List<EvidenceItem> = { ts -> NativeRaspBridge.scan(ts) },
) : PostureDetector {
    override val id: String = "android-rasp"

    override fun detect(): List<EvidenceItem> {
        val now = System.currentTimeMillis()
        val evidence = mutableListOf<EvidenceItem>()
        val appContext = context.applicationContext ?: context

        config.expectedApplicationId?.let { expectedPkg ->
            evidence += probe("application-id", ProbeEngine.KOTLIN, now) {
                appContext.packageName != expectedPkg
            }
        }

        if (config.trustedSignerSha256Hex.isNotEmpty()) {
            evidence += checkSigners(appContext, config.trustedSignerSha256Hex, now)
        }

        evidence += probe("hook-library", ProbeEngine.KOTLIN, now) {
            File("/proc/self/maps").inputStream().use { stream ->
                matchesIndicator(readBounded(stream, config.maxMapsBytes).toString(Charsets.UTF_8), config.markers)
            }
        }

        evidence += nativeScan(now)
        evidence += probe("debugger", ProbeEngine.FRAMEWORK, now) {
            Debug.isDebuggerConnected() || Debug.waitingForDebugger()
        }
        evidence += probe("debuggable-app", ProbeEngine.FRAMEWORK, now) {
            appContext.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0
        }
        evidence += EvidenceItem(
            checkId = "root-path",
            engine = ProbeEngine.KOTLIN,
            status = rootPathStatus(config.rootPaths, ::statPathCheck),
            timestampEpochMs = now,
        )
        evidence += probe("apk-integrity", ProbeEngine.KOTLIN, now) {
            val apk = File(appContext.packageCodePath)
            !AndroidApkVerifier.verify(
                apkFile = apk,
                expectedDigests = config.expectedPayloadDigests,
                requireEmbeddedPolicyAsset = config.requireEmbeddedPolicyAsset,
            )
        }
        evidence += probe("hook-classes", ProbeEngine.FRAMEWORK, now) {
            hasHookClass(appContext.classLoader, config.hookFrameworkClasses)
        }
        evidence += probe("build-tags", ProbeEngine.FRAMEWORK, now) {
            Build.TAGS?.contains("test-keys") == true
        }
        evidence += EvidenceItem(
            checkId = "network-cleartext-permitted",
            engine = ProbeEngine.FRAMEWORK,
            status = try {
                if (NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted) Status.DETECTED else Status.CLEAR
            } catch (_: Exception) {
                Status.UNAVAILABLE
            },
            isAdvisory = true,
            timestampEpochMs = now,
        )
        evidence += probe("environment-hardware", ProbeEngine.FRAMEWORK, now) {
            isEmulatorFingerprint(
                Build.FINGERPRINT.orEmpty(),
                Build.MODEL.orEmpty(),
                Build.BRAND.orEmpty(),
                Build.DEVICE.orEmpty(),
                Build.PRODUCT.orEmpty(),
                Build.HARDWARE.orEmpty(),
            )
        }
        evidence += probe("virtual-space", ProbeEngine.FRAMEWORK, now) {
            val filesDir = appContext.filesDir?.absolutePath.orEmpty()
            filesDir.isNotEmpty() && isVirtualSpacePath(filesDir, appContext.packageName)
        }

        return evidence
    }

    private fun statPathCheck(path: String): PathCheck = try {
        Os.stat(path)
        PathCheck.Present
    } catch (e: ErrnoException) {
        if (e.errno == OsConstants.ENOENT) PathCheck.Absent else PathCheck.Denied
    } catch (_: Exception) {
        PathCheck.Denied
    }

    private fun hasHookClass(loader: ClassLoader, names: List<String>): Boolean = names.any { name ->
        try {
            Class.forName(name, false, loader)
            true
        } catch (_: ClassNotFoundException) {
            false
        } catch (_: Throwable) {
            false
        }
    }

    private fun readBounded(input: InputStream, limit: Int): ByteArray {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(4096)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            require(output.size() + count <= limit) { "Probe input exceeds limit" }
            output.write(buffer, 0, count)
        }
        return output.toByteArray()
    }

    public companion object {
        public fun checkSigners(
            context: Context,
            trusted: Set<String>,
            timestampEpochMs: Long = System.currentTimeMillis(),
        ): EvidenceItem = evaluateSignersForApi(
            sdkInt = Build.VERSION.SDK_INT,
            trusted = trusted,
            timestampEpochMs = timestampEpochMs,
            readModernSigners = {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    val info = context.packageManager.getPackageInfo(
                        context.packageName,
                        PackageManager.GET_SIGNING_CERTIFICATES,
                    )
                    info.signingInfo?.apkContentsSigners.orEmpty().map { it.toByteArray() }
                } else {
                    emptyList()
                }
            },
            readLegacySigners = {
                @Suppress("DEPRECATION")
                val info = context.packageManager.getPackageInfo(
                    context.packageName,
                    PackageManager.GET_SIGNATURES,
                )
                @Suppress("DEPRECATION")
                info.signatures.orEmpty().mapNotNull { it?.toByteArray() }
            },
        )

        internal fun evaluateSignersForApi(
            sdkInt: Int,
            trusted: Set<String>,
            timestampEpochMs: Long = 0L,
            readModernSigners: () -> List<ByteArray>,
            readLegacySigners: () -> List<ByteArray>,
        ): EvidenceItem = try {
            val rawCerts = if (sdkInt >= Build.VERSION_CODES.P) {
                readModernSigners()
            } else {
                readLegacySigners()
            }
            val actual = rawCerts.map { bytes ->
                MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
            }.toSet()
            EvidenceItem(
                checkId = "signing-certificate",
                engine = ProbeEngine.FRAMEWORK,
                status = signerStatus(actual, trusted),
                timestampEpochMs = timestampEpochMs,
            )
        } catch (_: Exception) {
            EvidenceItem(
                checkId = "signing-certificate",
                engine = ProbeEngine.FRAMEWORK,
                status = Status.UNAVAILABLE,
                timestampEpochMs = timestampEpochMs,
            )
        }
    }
}
