package com.apparmorx.flutter

import android.app.Activity
import android.os.Handler
import android.os.Looper
import com.apparmorx.attest.AttestationResult
import com.apparmorx.attest.RequestBinding
import com.apparmorx.core.model.SecurityPosture
import com.apparmorx.pinning.PinFailureMode
import com.apparmorx.policy.ManifestVerificationResult
import com.apparmorx.sdk.AndroidScreenShield
import com.apparmorx.sdk.AppArmorX
import com.apparmorx.sdk.AppArmorXClient
import com.apparmorx.sdk.android
import com.apparmorx.vault.BiometricPromptConfig
import com.apparmorx.vault.KeyAlgorithm
import com.apparmorx.vault.KeyProtectionLevel
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.MethodChannel.MethodCallHandler
import io.flutter.plugin.common.MethodChannel.Result
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.lang.ref.WeakReference

public class ApparmorxFlutterPlugin : FlutterPlugin, ActivityAware, MethodCallHandler, EventChannel.StreamHandler {
    private lateinit var channel: MethodChannel
    private lateinit var postureChannel: EventChannel
    private lateinit var appContext: android.content.Context

    private val mainHandler = Handler(Looper.getMainLooper())
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @Volatile
    private var client: AppArmorXClient? = null

    @Volatile
    private var postureJob: Job? = null

    @Volatile
    private var screenShield: AndroidScreenShield? = null

    @Volatile
    private var currentActivity: WeakReference<Activity>? = null

    @Volatile
    private var postureIntervalMs: Long = 5_000L

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        appContext = binding.applicationContext
        channel = MethodChannel(binding.binaryMessenger, "com.apparmorx.flutter/bridge")
        channel.setMethodCallHandler(this)
        postureChannel = EventChannel(binding.binaryMessenger, "com.apparmorx.flutter/posture")
        postureChannel.setStreamHandler(this)
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel.setMethodCallHandler(null)
        postureChannel.setStreamHandler(null)
        disposeResources()
        scope.cancel()
    }

    override fun onAttachedToActivity(binding: ActivityPluginBinding) {
        currentActivity = WeakReference(binding.activity)
        screenShield?.attachActivity(binding.activity)
    }

    override fun onDetachedFromActivityForConfigChanges() {
        currentActivity = null
    }

    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) {
        currentActivity = WeakReference(binding.activity)
        screenShield?.attachActivity(binding.activity)
    }

    override fun onDetachedFromActivity() {
        currentActivity = null
    }

    override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
        val active = client ?: return
        val sink = events ?: return
        postureJob?.cancel()
        active.startMonitoring(scope = scope, intervalMs = postureIntervalMs)
        postureJob = scope.launch {
            active.posture.collect { posture ->
                val map = postureToMap(posture)
                mainHandler.post { sink.success(map) }
            }
        }
    }

    override fun onCancel(arguments: Any?) {
        postureJob?.cancel()
        postureJob = null
        client?.stopMonitoring()
    }

    override fun onMethodCall(call: MethodCall, result: Result) {
        when (call.method) {
            "initialize" -> {
                val pubKey = call.argument<String>("ed25519PublicKey").orEmpty()
                val expectedPkg = call.argument<String>("expectedPackageOrBundleId")
                val remoteUrl = call.argument<String>("remoteManifestUrl").orEmpty()
                val mTlsAlias = call.argument<String>("clientIdentityAlias")
                val cloudProject = call.argument<Number>("playIntegrityCloudProjectNumber")?.toLong() ?: 0L
                val failClosed = call.argument<Boolean>("failClosedPinning") ?: true
                val antiPtrace = call.argument<Boolean>("antiPtraceHardening") ?: false
                val killHooking = call.argument<Boolean>("killOnConfirmedHooking") ?: false
                val enableShield = call.argument<Boolean>("enableScreenShield") ?: false
                val telemetryUrl = call.argument<String>("telemetryEndpoint").orEmpty()
                val telemetryKey = call.argument<String>("telemetryHmacKey").orEmpty()
                val intervalMs = (call.argument<Number>("postureIntervalMs")?.toLong() ?: 5_000L).coerceAtLeast(250L)

                disposeResources()
                postureIntervalMs = intervalMs

                val created = AppArmorX.android(appContext) {
                    if (pubKey.isNotEmpty()) ed25519PublicKey = pubKey
                    if (remoteUrl.isNotEmpty()) remoteManifestUrl = remoteUrl
                    if (mTlsAlias != null) clientIdentityAlias = mTlsAlias
                    if (cloudProject > 0L) playIntegrityCloudProjectNumber = cloudProject
                    if (telemetryUrl.isNotEmpty()) telemetryEndpoint = telemetryUrl
                    if (telemetryKey.isNotEmpty()) telemetryHmacKey = telemetryKey
                    secureScreen = enableShield || secureScreen
                    pinFailureMode = if (failClosed) PinFailureMode.FAIL_CLOSED else PinFailureMode.REPORT_ONLY
                    if (expectedPkg != null || antiPtrace || killHooking) {
                        raspConfig = raspConfig.copy(
                            expectedApplicationId = expectedPkg ?: raspConfig.expectedApplicationId,
                            enforcement = raspConfig.enforcement.copy(
                                antiPtraceHardening = antiPtrace || raspConfig.enforcement.antiPtraceHardening,
                                killOnConfirmedHooking = killHooking || raspConfig.enforcement.killOnConfirmedHooking,
                            ),
                        )
                    }
                }
                client = created
                val shield = AndroidScreenShield(
                    context = appContext,
                    initialSecureScreen = enableShield,
                    initialActivity = currentActivity?.get(),
                )
                screenShield = shield
                result.success(null)
            }

            "setScreenShieldEnabled" -> {
                val enabled = call.arguments as? Boolean ?: false
                val shield = screenShield ?: AndroidScreenShield(
                    context = appContext,
                    initialSecureScreen = enabled,
                    initialActivity = currentActivity?.get(),
                ).also { screenShield = it }
                shield.update(secureScreen = enabled)
                result.success(null)
            }

            "dispose" -> {
                disposeResources()
                result.success(null)
            }

            "scanPosture" -> {
                val active = client ?: return result.error("E_NOT_INITIALIZED", "Call initialize first", null)
                result.success(postureToMap(active.scan()))
            }

            "applySignedPinManifest" -> {
                val active = client ?: return result.error("E_NOT_INITIALIZED", "Call initialize first", null)
                val bytes = call.arguments as? ByteArray ?: return result.success(false)
                val verified = active.applySignedPinManifest(bytes) is ManifestVerificationResult.Verified
                result.success(verified)
            }

            "applySignedPolicy" -> {
                val active = client ?: return result.error("E_NOT_INITIALIZED", "Call initialize first", null)
                val bytes = call.arguments as? ByteArray ?: return result.success(false)
                val verified = active.applySignedPolicy(bytes) is ManifestVerificationResult.Verified
                result.success(verified)
            }

            "refreshPins" -> {
                val active = client ?: return result.error("E_NOT_INITIALIZED", "Call initialize first", null)
                val force = call.arguments as? Boolean ?: true
                scope.launch {
                    val outcome = runCatching { active.refreshPins(force = force) }
                    mainHandler.post {
                        outcome.fold(
                            onSuccess = { res -> result.success(res is ManifestVerificationResult.Verified) },
                            onFailure = { err -> result.error("E_REFRESH_PINS", err.message, null) },
                        )
                    }
                }
            }

            "getActivePinsForHost" -> {
                val active = client ?: return result.success(emptyList<String>())
                val host = (call.arguments as? String)?.lowercase().orEmpty()
                val manifest = active.pinManifestStore.currentManifest() ?: return result.success(emptyList<String>())
                val pins = if (manifest.emergencyBypassAllPins) {
                    emptyList()
                } else {
                    manifest.rules
                        .filter { rule ->
                            val clean = rule.hostPattern.lowercase().trimStart('*', '.')
                            host == clean || (rule.includeSubdomains && host.endsWith(".$clean"))
                        }
                        .flatMap { it.spkiSha256Pins }
                }
                result.success(pins)
            }

            "getAllActivePins" -> {
                val active = client ?: return result.success(emptyMap<String, List<String>>())
                val manifest = active.pinManifestStore.currentManifest() ?: return result.success(emptyMap<String, List<String>>())
                val map = if (manifest.emergencyBypassAllPins) {
                    emptyMap()
                } else {
                    manifest.rules.associate { it.hostPattern.lowercase() to it.spkiSha256Pins }
                }
                result.success(map)
            }

            "ensureKeyPair" -> {
                val active = client ?: return result.error("E_NOT_INITIALIZED", "Call initialize first", null)
                val alias = call.argument<String>("alias").orEmpty()
                val protectionName = call.argument<String>("protectionLevel") ?: "HARDWARE_PREFERRED"
                val level = KeyProtectionLevel.entries.firstOrNull { it.name == protectionName }
                    ?: KeyProtectionLevel.HARDWARE_PREFERRED
                scope.launch {
                    val outcome = active.vault.ensureKeyPair(alias, KeyAlgorithm.EC_P256, level)
                    mainHandler.post {
                        outcome.fold(
                            onSuccess = { meta -> result.success(meta.publicKeyDer) },
                            onFailure = { err -> result.error("E_VAULT_KEY", err.message, null) },
                        )
                    }
                }
            }

            "signWithVault" -> {
                val active = client ?: return result.error("E_NOT_INITIALIZED", "Call initialize first", null)
                val alias = call.argument<String>("alias").orEmpty()
                val payload = call.argument<ByteArray>("payload") ?: ByteArray(0)
                val promptTitle = call.argument<String>("promptTitle")
                scope.launch {
                    val outcome = active.vault.sign(
                        alias = alias,
                        payload = payload,
                        promptConfig = promptTitle?.let { BiometricPromptConfig(title = it) },
                    )
                    mainHandler.post {
                        outcome.fold(
                            onSuccess = { sig -> result.success(sig.signatureDer) },
                            onFailure = { err -> result.error("E_VAULT_SIGN", err.message, null) },
                        )
                    }
                }
            }

            "encryptWithVault" -> {
                val active = client ?: return result.error("E_NOT_INITIALIZED", "Call initialize first", null)
                val alias = call.argument<String>("alias").orEmpty()
                val plaintext = call.argument<ByteArray>("plaintext") ?: ByteArray(0)
                val aad = call.argument<ByteArray>("associatedData") ?: ByteArray(0)
                val protectionName = call.argument<String>("protectionLevel") ?: "HARDWARE_PREFERRED"
                val promptTitle = call.argument<String>("promptTitle")
                val level = KeyProtectionLevel.entries.firstOrNull { it.name == protectionName }
                    ?: KeyProtectionLevel.HARDWARE_PREFERRED
                scope.launch {
                    val outcome = active.vault.encrypt(
                        alias = alias,
                        plaintext = plaintext,
                        associatedData = aad,
                        protection = level,
                        promptConfig = promptTitle?.let { BiometricPromptConfig(title = it) },
                    )
                    mainHandler.post {
                        outcome.fold(
                            onSuccess = { enc -> result.success(enc.ciphertext) },
                            onFailure = { err -> result.error("E_VAULT_ENCRYPT", err.message, null) },
                        )
                    }
                }
            }

            "decryptWithVault" -> {
                val active = client ?: return result.error("E_NOT_INITIALIZED", "Call initialize first", null)
                val alias = call.argument<String>("alias").orEmpty()
                val ciphertext = call.argument<ByteArray>("ciphertext") ?: ByteArray(0)
                val aad = call.argument<ByteArray>("associatedData") ?: ByteArray(0)
                val promptTitle = call.argument<String>("promptTitle")
                scope.launch {
                    val outcome = active.vault.decrypt(
                        alias = alias,
                        ciphertext = ciphertext,
                        associatedData = aad,
                        promptConfig = promptTitle?.let { BiometricPromptConfig(title = it) },
                    )
                    mainHandler.post {
                        outcome.fold(
                            onSuccess = { plain -> result.success(plain) },
                            onFailure = { err -> result.error("E_VAULT_DECRYPT", err.message, null) },
                        )
                    }
                }
            }

            "attestRequest" -> {
                val active = client ?: return result.error("E_NOT_INITIALIZED", "Call initialize first", null)
                val method = call.argument<String>("method") ?: "GET"
                val path = call.argument<String>("canonicalPathWithQuery") ?: "/"
                val body = call.argument<ByteArray>("bodyBytes") ?: ByteArray(0)
                val epochSec = call.argument<Number>("epochSeconds")?.toLong() ?: (System.currentTimeMillis() / 1000L)
                val nonce = call.argument<String>("nonceUuid").orEmpty()
                val binding = RequestBinding.compute(method, path, epochSec, nonce, body)
                scope.launch {
                    val map = when (val res = active.attestation.attestRequest(binding)) {
                        is AttestationResult.Success -> mapOf(
                            "outcome" to "SUCCESS",
                            "platform" to res.platform,
                            "tokenOrAssertion" to res.tokenOrAssertion,
                            "keyId" to res.keyId,
                            "timestamp" to binding.epochSeconds.toString(),
                            "nonce" to binding.nonceUuid,
                            "requestHash" to binding.requestHashBase64Url,
                            "errorReason" to null,
                        )
                        is AttestationResult.Unavailable -> mapOf(
                            "outcome" to "UNAVAILABLE",
                            "platform" to res.platform,
                            "tokenOrAssertion" to null,
                            "keyId" to null,
                            "timestamp" to binding.epochSeconds.toString(),
                            "nonce" to binding.nonceUuid,
                            "requestHash" to binding.requestHashBase64Url,
                            "errorReason" to res.reason,
                        )
                        is AttestationResult.Failure -> mapOf(
                            "outcome" to "FAILURE",
                            "platform" to res.platform,
                            "tokenOrAssertion" to null,
                            "keyId" to null,
                            "timestamp" to binding.epochSeconds.toString(),
                            "nonce" to binding.nonceUuid,
                            "requestHash" to binding.requestHashBase64Url,
                            "errorReason" to res.reason,
                        )
                    }
                    mainHandler.post { result.success(map) }
                }
            }

            else -> result.notImplemented()
        }
    }

    private fun disposeResources() {
        postureJob?.cancel()
        postureJob = null
        screenShield?.release()
        screenShield = null
        client?.close()
        client = null
    }

    private fun postureToMap(posture: SecurityPosture): Map<String, Any?> = mapOf(
        "state" to posture.state.name,
        "policySequence" to posture.policySequence,
        "generatedAtEpochMs" to posture.generatedAtEpochMs,
        "evidence" to posture.evidence.map { item ->
            mapOf(
                "checkId" to item.checkId,
                "engine" to item.engine.name,
                "status" to item.status.name,
                "reasonCode" to item.reasonCode,
                "isAdvisory" to item.isAdvisory,
                "timestampEpochMs" to item.timestampEpochMs,
            )
        },
    )
}
