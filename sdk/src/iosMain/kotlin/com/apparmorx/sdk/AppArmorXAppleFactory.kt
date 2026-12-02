package com.apparmorx.sdk

import com.apparmorx.attest.AppleAppAttestProvider
import com.apparmorx.attest.KeychainAppAttestKeyIdStore
import com.apparmorx.attest.UserDefaultsAppAttestKeyIdStore
import com.apparmorx.pinning.FilePinManifestPersistence
import com.apparmorx.rasp.ApplePostureDetector
import com.apparmorx.telemetry.FileQueueStorage
import com.apparmorx.vault.AppleHardwareKeyVault

public fun AppArmorX.apple(
    configure: AppArmorXConfig.() -> Unit = {},
): AppArmorXClient {
    val resolvedConfigure: AppArmorXConfig.() -> Unit = {
        apply(configure)
        if (manifestCachePersistence == null && applePersistentKeychain) {
            manifestCachePersistence = FilePinManifestPersistence()
        }
    }
    val cfg = AppArmorXConfig().apply(resolvedConfigure)
    val vault = cfg.customVault ?: AppleHardwareKeyVault(persistentKeys = cfg.applePersistentKeychain)
    val attestation = cfg.customAttestationProvider ?: AppleAppAttestProvider(
        keyStore = if (cfg.applePersistentKeychain) KeychainAppAttestKeyIdStore() else UserDefaultsAppAttestKeyIdStore(),
    )
    val storage = cfg.customQueueStorage ?: FileQueueStorage(FileQueueStorage.defaultQueuePath())

    if (cfg.raspConfig.enforcement.antiPtraceHardening && !cfg.debuggable) {
        ApplePostureDetector.applyOptInPtraceHardening(cfg.raspConfig.enforcement, cfg.debuggable)
    }

    return createCustom(
        detectors = listOf(ApplePostureDetector(cfg.raspConfig, clockMillis = cfg.clockMillis)),
        vault = vault,
        attestation = attestation,
        queueStorage = storage,
        configure = resolvedConfigure,
    )
}

/**
 * One-line Apple initialization returning and registering the shared [AppArmorX] client.
 */
public fun AppArmorX.initApple(
    configure: AppArmorXConfig.() -> Unit = {},
): AppArmorXClient = registerShared(apple(configure))
