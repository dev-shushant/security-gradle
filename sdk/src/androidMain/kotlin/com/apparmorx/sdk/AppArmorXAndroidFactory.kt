package com.apparmorx.sdk

import android.content.Context
import android.content.pm.ApplicationInfo
import com.apparmorx.attest.AndroidKeyAttestationProvider
import com.apparmorx.attest.PlayIntegrityAttestationProvider
import com.apparmorx.core.model.EnforcementAction
import com.apparmorx.pinning.FilePinManifestPersistence
import com.apparmorx.rasp.AndroidHookWatchdog
import com.apparmorx.rasp.AndroidPostureDetector
import com.apparmorx.telemetry.FileQueueStorage
import com.apparmorx.vault.AndroidHardwareKeyVault
import java.io.File
import java.util.Properties

public fun AppArmorX.android(
    context: Context,
    configure: AppArmorXConfig.() -> Unit = {},
): AppArmorXClient {
    val appContext = context.applicationContext ?: context
    val bundledProps = loadBundledPolicyProperties(appContext)
    val defaultPersistence = FilePinManifestPersistence(File(appContext.noBackupFilesDir, "apparmorx_pins.cache"))

    val tempPreCfg = AppArmorXConfig().apply(configure)
    val isDebuggable = tempPreCfg.debuggable ||
        (appContext.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0

    val resolvedConfigure: AppArmorXConfig.() -> Unit = {
        bundledProps?.let { props -> applyBundledPolicyDefaults(props, isDebuggable) }
        apply(configure)
        debuggable = isDebuggable
        if (manifestCachePersistence == null) {
            manifestCachePersistence = defaultPersistence
        }
        if (isDebuggable && raspConfig.enforcement.killOnConfirmedHooking) {
            raspConfig = raspConfig.copy(
                enforcement = raspConfig.enforcement.copy(killOnConfirmedHooking = false),
            )
        }
    }

    val cfg = AppArmorXConfig().apply(resolvedConfigure)
    val vault = cfg.customVault ?: AndroidHardwareKeyVault(appContext)
    val attestation = cfg.customAttestationProvider ?: if (cfg.playIntegrityCloudProjectNumber > 0L) {
        PlayIntegrityAttestationProvider(appContext, cfg.playIntegrityCloudProjectNumber)
    } else {
        AndroidKeyAttestationProvider()
    }
    val queueFile = File(appContext.noBackupFilesDir, "apparmorx_telemetry.queue")
    val storage = cfg.customQueueStorage ?: FileQueueStorage(queueFile)

    if (cfg.raspConfig.enforcement.killOnConfirmedHooking && !isDebuggable) {
        AndroidHookWatchdog.start(cfg.raspConfig.enforcement, isDebuggable)
    }

    return createCustom(
        detectors = listOf(AndroidPostureDetector(appContext, cfg.raspConfig)),
        vault = vault,
        attestation = attestation,
        queueStorage = storage,
        configure = resolvedConfigure,
    )
}

/**
 * One-line Android initialization returning and registering the shared [AppArmorX] client.
 */
public fun AppArmorX.initAndroid(
    context: Context,
    configure: AppArmorXConfig.() -> Unit = {},
): AppArmorXClient = registerShared(android(context, configure))

private fun loadBundledPolicyProperties(context: Context): Properties? = try {
    context.assets.open("apparmorx/policy.properties").use { stream ->
        Properties().apply { load(stream) }
    }
} catch (_: Exception) {
    null
}

private fun AppArmorXConfig.applyBundledPolicyDefaults(props: Properties, isDebuggable: Boolean) {
    val expectedId = props.getProperty("applicationId")?.trim()?.takeIf { it.isNotEmpty() }
    val certs = props.getProperty("certificates")
        ?.split(',')
        ?.map { it.trim().lowercase() }
        ?.filter { it.isNotEmpty() }
        ?.toSet()
        .orEmpty()
    val markersProp = props.getProperty("markers")
        ?.split(',')
        ?.map { it.trim() }
        ?.filter { it.isNotEmpty() }
        .orEmpty()
    val digests = props.getProperty("payloadDigests")
        ?.split(',')
        ?.mapNotNull { entry ->
            val idx = entry.indexOf(':')
            if (idx <= 0) null else entry.substring(0, idx).trim() to entry.substring(idx + 1).trim().lowercase()
        }
        ?.toMap()
        .orEmpty()

    val restrictedAction = props.getProperty("restrictedAction")
        ?.let { runCatching { EnforcementAction.valueOf(it.trim().uppercase()) }.getOrNull() }
        ?: raspConfig.enforcement.restrictedAction
    val enforceIndeterminate = props.getProperty("enforceIndeterminate")?.toBooleanStrictOrNull()
        ?: raspConfig.enforcement.enforceIndeterminate
    val antiPtrace = props.getProperty("antiPtraceHardening")?.toBooleanStrictOrNull()
        ?: raspConfig.enforcement.antiPtraceHardening
    val killOnHooking = (props.getProperty("killOnConfirmedHooking")?.toBooleanStrictOrNull() ?: false) && !isDebuggable

    raspConfig = raspConfig.copy(
        expectedApplicationId = raspConfig.expectedApplicationId ?: expectedId,
        trustedSignerSha256Hex = if (raspConfig.trustedSignerSha256Hex.isEmpty()) certs else raspConfig.trustedSignerSha256Hex,
        expectedPayloadDigests = if (raspConfig.expectedPayloadDigests.isEmpty()) digests else raspConfig.expectedPayloadDigests,
        markers = if (markersProp.isNotEmpty()) markersProp else raspConfig.markers,
        enforcement = raspConfig.enforcement.copy(
            restrictedAction = restrictedAction,
            enforceIndeterminate = enforceIndeterminate,
            antiPtraceHardening = antiPtrace,
            killOnConfirmedHooking = killOnHooking,
        ),
    )
}
