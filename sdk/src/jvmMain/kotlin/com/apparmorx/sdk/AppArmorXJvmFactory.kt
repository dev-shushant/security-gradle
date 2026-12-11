package com.apparmorx.sdk

import com.apparmorx.attest.JvmUnavailableAttestationProvider
import com.apparmorx.pinning.FilePinManifestPersistence
import com.apparmorx.telemetry.FileQueueStorage
import com.apparmorx.telemetry.InMemoryQueueStorage
import com.apparmorx.vault.JvmHardwareKeyVault
import java.io.File

public fun AppArmorX.jvm(
    queueFile: File? = null,
    pinCacheFile: File? = null,
    configure: AppArmorXConfig.() -> Unit = {},
): AppArmorXClient {
    val resolvedConfigure: AppArmorXConfig.() -> Unit = {
        apply(configure)
        if (manifestCachePersistence == null && pinCacheFile != null) {
            manifestCachePersistence = FilePinManifestPersistence(pinCacheFile)
        }
        if (telemetryAbi == "unknown") {
            telemetryAbi = System.getProperty("os.arch") ?: "jvm"
        }
        if (debuggable) {
            raspConfig = raspConfig.copy(
                enforcement = raspConfig.enforcement.copy(
                    antiPtraceHardening = false,
                    killOnConfirmedHooking = false,
                ),
            )
        }
    }
    val cfg = AppArmorXConfig().apply(resolvedConfigure)
    val vault = cfg.customVault ?: JvmHardwareKeyVault()
    val attestation = cfg.customAttestationProvider ?: JvmUnavailableAttestationProvider()
    val storage = cfg.customQueueStorage ?: if (queueFile != null) FileQueueStorage(queueFile) else InMemoryQueueStorage()

    return createCustom(
        detectors = emptyList(),
        vault = vault,
        attestation = attestation,
        queueStorage = storage,
        configure = resolvedConfigure,
    )
}

/**
 * One-line JVM initialization returning and registering the shared [AppArmorX] client.
 */
public fun AppArmorX.initJvm(
    queueFile: File? = null,
    pinCacheFile: File? = null,
    configure: AppArmorXConfig.() -> Unit = {},
): AppArmorXClient = registerShared(jvm(queueFile, pinCacheFile, configure))
