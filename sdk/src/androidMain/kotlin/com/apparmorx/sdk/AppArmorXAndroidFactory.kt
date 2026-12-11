package com.apparmorx.sdk

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.Process
import com.apparmorx.attest.AndroidKeyAttestationProvider
import com.apparmorx.attest.PlayIntegrityAttestationProvider
import com.apparmorx.core.model.EnforcementAction
import com.apparmorx.core.model.TelemetryDetail
import com.apparmorx.pinning.FilePinManifestPersistence
import com.apparmorx.rasp.AndroidHookWatchdog
import com.apparmorx.rasp.AndroidPostureDetector
import com.apparmorx.rasp.NativeRaspBridge
import com.apparmorx.telemetry.FileQueueStorage
import com.apparmorx.telemetry.TELEMETRY_HEADER_PREFIX
import com.apparmorx.telemetry.validateTelemetryHeader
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

    var screenShield: AndroidScreenShield? = null

    val resolvedConfigure: AppArmorXConfig.() -> Unit = {
        bundledProps?.let { props -> applyBundledPolicyDefaults(props, isDebuggable) }
        apply(configure)
        debuggable = isDebuggable
        if (telemetryApplicationId == "unknown") {
            telemetryApplicationId = appContext.packageName ?: "unknown"
        }
        if (telemetryOsVersion == 0) {
            telemetryOsVersion = Build.VERSION.SDK_INT
        }
        if (telemetryAbi == "unknown") {
            telemetryAbi = Build.SUPPORTED_ABIS.firstOrNull() ?: "unknown"
        }
        if (manifestCachePersistence == null) {
            manifestCachePersistence = defaultPersistence
        }
        if (isDebuggable) {
            raspConfig = raspConfig.copy(
                enforcement = raspConfig.enforcement.copy(
                    antiPtraceHardening = false,
                    killOnConfirmedHooking = false,
                ),
            )
        }
        if (!isDebuggable && raspConfig.enforcement.killOnConfirmedHooking && onConfirmedHookingTerminate == null) {
            onConfirmedHookingTerminate = { Process.killProcess(Process.myPid()) }
        }
        val previousClose = onCloseHook
        onCloseHook = {
            screenShield?.release()
            previousClose?.invoke()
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

    val enableSecure = cfg.secureScreen || cfg.raspConfig.enforcement.secureScreen
    val enableFilter = cfg.filterTouches || cfg.raspConfig.enforcement.filterTouches
    if (enableSecure || enableFilter) {
        screenShield = AndroidScreenShield(
            context = appContext,
            initialSecureScreen = enableSecure,
            initialFilterTouches = enableFilter,
        )
    }

    invokeOptInPtraceIfAllowed(
        antiPtraceEnabled = cfg.raspConfig.enforcement.antiPtraceHardening,
        isDebuggable = isDebuggable,
    ) {
        // Opt-in best-effort ptrace self-protection; on modern SELinux-enforcing Android devices
        // this can be a no-op when PR_SET_DUMPABLE / ptrace checks are restricted by policy.
        NativeRaspBridge.hardenAgainstPtraceAttach()
    }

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

internal fun AppArmorXConfig.applyBundledPolicyPropertiesForTesting(
    props: Properties,
    isDebuggable: Boolean,
) {
    applyBundledPolicyDefaults(props, isDebuggable)
}

internal inline fun invokeOptInPtraceIfAllowed(
    antiPtraceEnabled: Boolean,
    isDebuggable: Boolean,
    block: () -> Unit,
) {
    if (antiPtraceEnabled && !isDebuggable) {
        block()
    }
}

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
    val antiPtrace = (props.getProperty("antiPtraceHardening")?.toBooleanStrictOrNull()
        ?: raspConfig.enforcement.antiPtraceHardening) && !isDebuggable
    val killOnHooking = (props.getProperty("killOnConfirmedHooking")?.toBooleanStrictOrNull() ?: false) && !isDebuggable
    val secure = props.getProperty("secureScreen")?.toBooleanStrictOrNull()
        ?: (secureScreen || raspConfig.enforcement.secureScreen)
    val filter = props.getProperty("filterTouches")?.toBooleanStrictOrNull()
        ?: (filterTouches || raspConfig.enforcement.filterTouches)

    val telemetryUrl = props.getProperty("telemetryUrl")?.trim().orEmpty()
    val safeTelemetryUrl = if (telemetryUrl.startsWith("https://")) telemetryUrl else ""
    val hmacKey = props.getProperty("telemetryHmacKey")?.trim().orEmpty()
    val detail = props.getProperty("telemetryDetail")
        ?.let { runCatching { TelemetryDetail.valueOf(it.trim().uppercase()) }.getOrNull() }
        ?: telemetryDetail
    val parsedHeaders = linkedMapOf<String, String>()
    for (propName in props.stringPropertyNames()) {
        if (!propName.startsWith(TELEMETRY_HEADER_PREFIX)) continue
        val headerName = propName.removePrefix(TELEMETRY_HEADER_PREFIX).trim()
        val headerValue = props.getProperty(propName)?.trim()
        val valid = runCatching { validateTelemetryHeader(headerName, headerValue) }.isSuccess
        if (valid && headerValue != null) {
            parsedHeaders[headerName] = headerValue
        }
    }

    secureScreen = secure
    filterTouches = filter
    if (this.telemetryEndpoint.isBlank() && safeTelemetryUrl.isNotEmpty()) {
        this.telemetryEndpoint = safeTelemetryUrl
    }
    if (this.telemetryHmacKey.isBlank() && hmacKey.isNotEmpty()) {
        this.telemetryHmacKey = hmacKey
    }
    this.telemetryDetail = detail
    if (this.telemetryHeaders.isEmpty() && parsedHeaders.isNotEmpty()) {
        this.telemetryHeaders = parsedHeaders
    }
    if (!expectedId.isNullOrEmpty() && this.telemetryApplicationId == "unknown") {
        this.telemetryApplicationId = expectedId
    }

    raspConfig = raspConfig.copy(
        expectedApplicationId = raspConfig.expectedApplicationId ?: expectedId,
        trustedSignerSha256Hex = if (raspConfig.trustedSignerSha256Hex.isEmpty()) certs else raspConfig.trustedSignerSha256Hex,
        expectedPayloadDigests = if (raspConfig.expectedPayloadDigests.isEmpty()) digests else raspConfig.expectedPayloadDigests,
        markers = if (markersProp.isNotEmpty()) markersProp else raspConfig.markers,
        enforcement = raspConfig.enforcement.copy(
            restrictedAction = restrictedAction,
            enforceIndeterminate = enforceIndeterminate,
            secureScreen = secure,
            filterTouches = filter,
            telemetryUrl = safeTelemetryUrl,
            telemetryHmacKey = hmacKey,
            telemetryDetail = detail,
            telemetryHeaders = parsedHeaders,
            antiPtraceHardening = antiPtrace,
            killOnConfirmedHooking = killOnHooking,
        ),
    )
}
