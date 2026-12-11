package com.apparmorx.reactnative

import android.util.Base64
import com.apparmorx.attest.AttestationResult
import com.apparmorx.attest.RequestBinding
import com.apparmorx.pinning.AppArmorXClientKeyManager
import com.apparmorx.pinning.AppArmorXPinningTrustManager
import com.apparmorx.pinning.PinFailureMode
import com.apparmorx.policy.ManifestVerificationResult
import com.apparmorx.sdk.AndroidScreenShield
import com.apparmorx.sdk.AppArmorX
import com.apparmorx.sdk.AppArmorXClient
import com.apparmorx.sdk.android
import com.apparmorx.vault.BiometricPromptConfig
import com.apparmorx.vault.KeyAlgorithm
import com.apparmorx.vault.KeyProtectionLevel
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.LifecycleEventListener
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.bridge.ReadableMap
import com.facebook.react.modules.network.OkHttpClientFactory
import com.facebook.react.modules.network.OkHttpClientProvider
import com.facebook.react.modules.network.ReactCookieJarContainer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import okhttp3.OkHttpClient
import java.security.KeyStore
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * React Native New Architecture TurboModule delegate backed by `:sdk`.
 */
public class AppArmorXTurboModule(
    private val reactContext: ReactApplicationContext,
) : ReactContextBaseJavaModule(reactContext), LifecycleEventListener {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @Volatile
    private var client: AppArmorXClient? = null

    @Volatile
    private var screenShield: AndroidScreenShield? = null

    @Volatile
    private var configuredClientIdentityAlias: String? = null

    @Volatile
    private var configuredFailClosedPinning: Boolean = true

    init {
        reactContext.addLifecycleEventListener(this)
    }

    override fun getName(): String = "NativeAppArmorX"

    override fun onHostResume() {
        reactContext.currentActivity?.let { screenShield?.attachActivity(it) }
    }

    override fun onHostPause() {}

    override fun onHostDestroy() {}

    override fun invalidate() {
        reactContext.removeLifecycleEventListener(this)
        screenShield?.release()
        screenShield = null
        client?.close()
        client = null
        scope.cancel()
        super.invalidate()
    }

    @ReactMethod
    public fun initialize(config: ReadableMap, promise: Promise) {
        try {
            val publicKey = config.getStringOrEmpty("ed25519PublicKey")
            val expectedPkg = config.getOptionalString("expectedPackageOrBundleId")
            val remoteUrl = config.getStringOrEmpty("remoteManifestUrl")
            val mTlsAlias = config.getOptionalString("clientIdentityAlias")
            val cloudProject = if (config.hasKey("playIntegrityCloudProjectNumber")) {
                config.getDouble("playIntegrityCloudProjectNumber").toLong()
            } else {
                0L
            }
            val failClosed = if (config.hasKey("failClosedPinning")) config.getBoolean("failClosedPinning") else true
            val antiPtrace = if (config.hasKey("antiPtraceHardening")) config.getBoolean("antiPtraceHardening") else false
            val killHooking = if (config.hasKey("killOnConfirmedHooking")) config.getBoolean("killOnConfirmedHooking") else false
            val autoPin = if (config.hasKey("installPinning")) config.getBoolean("installPinning") else true
            val enableShield = if (config.hasKey("enableScreenShield")) config.getBoolean("enableScreenShield") else false
            val telemetryUrl = config.getStringOrEmpty("telemetryEndpoint")
            val telemetryKey = config.getStringOrEmpty("telemetryHmacKey")

            screenShield?.release()
            screenShield = null
            client?.close()
            client = null

            val created = AppArmorX.android(reactContext.applicationContext) {
                if (publicKey.isNotEmpty()) ed25519PublicKey = publicKey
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
            configuredClientIdentityAlias = mTlsAlias
            configuredFailClosedPinning = failClosed
            client = created
            screenShield = AndroidScreenShield(
                context = reactContext.applicationContext,
                initialSecureScreen = enableShield,
                initialActivity = reactContext.currentActivity,
            )
            if (autoPin) {
                applyPinnedOkHttpFactory(created, failClosed)
            }
            if (remoteUrl.isNotEmpty()) {
                scope.launch { runCatching { created.refreshPins(force = false) } }
            }
            promise.resolve(null)
        } catch (t: Throwable) {
            promise.reject("E_APPARMORX_INIT", t.message, t)
        }
    }

    @ReactMethod
    public fun setScreenShieldEnabled(enabled: Boolean, promise: Promise) {
        try {
            val shield = screenShield ?: AndroidScreenShield(
                context = reactContext.applicationContext,
                initialSecureScreen = enabled,
                initialActivity = reactContext.currentActivity,
            ).also { screenShield = it }
            shield.update(secureScreen = enabled)
            promise.resolve(null)
        } catch (t: Throwable) {
            promise.reject("E_SCREEN_SHIELD", t.message, t)
        }
    }

    @ReactMethod
    public fun dispose(promise: Promise) {
        try {
            screenShield?.release()
            screenShield = null
            client?.close()
            client = null
            promise.resolve(null)
        } catch (t: Throwable) {
            promise.reject("E_DISPOSE", t.message, t)
        }
    }

    @ReactMethod
    public fun scanPosture(promise: Promise) {
        try {
            val active = client ?: return promise.reject("E_NOT_INITIALIZED", "Call AppArmorX.initialize() first")
            val posture = active.scan()
            val map = Arguments.createMap().apply {
                putString("state", posture.state.name)
                putDouble("policySequence", posture.policySequence.toDouble())
                putDouble("generatedAtEpochMs", posture.generatedAtEpochMs.toDouble())
                val arr = Arguments.createArray()
                for (item in posture.evidence) {
                    arr.pushMap(
                        Arguments.createMap().apply {
                            putString("checkId", item.checkId)
                            putString("engine", item.engine.name)
                            putString("status", item.status.name)
                            putString("reasonCode", item.reasonCode)
                            putBoolean("isAdvisory", item.isAdvisory)
                            putDouble("timestampEpochMs", item.timestampEpochMs.toDouble())
                        },
                    )
                }
                putArray("evidence", arr)
            }
            promise.resolve(map)
        } catch (t: Throwable) {
            promise.reject("E_SCAN_FAILED", t.message, t)
        }
    }

    @ReactMethod
    public fun applySignedPinManifest(envelopeBase64: String, promise: Promise) {
        try {
            val active = client ?: return promise.reject("E_NOT_INITIALIZED", "Call AppArmorX.initialize() first")
            val bytes = Base64.decode(envelopeBase64, Base64.DEFAULT)
            val res = active.applySignedPinManifest(bytes)
            promise.resolve(res is ManifestVerificationResult.Verified)
        } catch (t: Throwable) {
            promise.reject("E_MANIFEST_FAILED", t.message, t)
        }
    }

    @ReactMethod
    public fun applySignedPolicy(envelopeBase64: String, promise: Promise) {
        try {
            val active = client ?: return promise.reject("E_NOT_INITIALIZED", "Call AppArmorX.initialize() first")
            val bytes = Base64.decode(envelopeBase64, Base64.DEFAULT)
            val res = active.applySignedPolicy(bytes)
            promise.resolve(res is ManifestVerificationResult.Verified)
        } catch (t: Throwable) {
            promise.reject("E_POLICY_FAILED", t.message, t)
        }
    }

    @ReactMethod
    public fun refreshPins(force: Boolean, promise: Promise) {
        val active = client ?: return promise.reject("E_NOT_INITIALIZED", "Call AppArmorX.initialize() first")
        scope.launch {
            runCatching { active.refreshPins(force = force) }.fold(
                onSuccess = { res -> promise.resolve(res is ManifestVerificationResult.Verified) },
                onFailure = { err -> promise.reject("E_REFRESH_PINS", err.message, err) },
            )
        }
    }

    @ReactMethod
    public fun installPinnedNetworking(promise: Promise) {
        try {
            val active = client ?: return promise.reject("E_NOT_INITIALIZED", "Call AppArmorX.initialize() first")
            applyPinnedOkHttpFactory(active, configuredFailClosedPinning)
            promise.resolve(null)
        } catch (t: Throwable) {
            promise.reject("E_PINNING_HOOK_FAILED", t.message, t)
        }
    }

    private fun applyPinnedOkHttpFactory(active: AppArmorXClient, failClosed: Boolean) {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(null as KeyStore?)
        }
        val systemTm = tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
        val pinningTm = AppArmorXPinningTrustManager(
            delegate = systemTm,
            manifestProvider = { active.pinManifestStore.currentManifest() },
            failureMode = if (failClosed) PinFailureMode.FAIL_CLOSED else PinFailureMode.REPORT_ONLY,
        )
        val keyManagers: Array<KeyManager>? = configuredClientIdentityAlias?.let { alias ->
            arrayOf(AppArmorXClientKeyManager(alias))
        }
        val sslContext = SSLContext.getInstance("TLS").apply {
            init(keyManagers, arrayOf(pinningTm), null)
        }
        OkHttpClientProvider.setOkHttpClientFactory(
            OkHttpClientFactory {
                OkHttpClient.Builder()
                    .cookieJar(ReactCookieJarContainer())
                    .sslSocketFactory(sslContext.socketFactory, pinningTm)
                    .build()
            },
        )
    }

    @ReactMethod
    public fun ensureKeyPair(alias: String, protection: String, promise: Promise) {
        val active = client ?: return promise.reject("E_NOT_INITIALIZED", "Call AppArmorX.initialize() first")
        val level = KeyProtectionLevel.entries.firstOrNull { it.name == protection }
            ?: KeyProtectionLevel.HARDWARE_PREFERRED
        scope.launch {
            active.vault.ensureKeyPair(alias, KeyAlgorithm.EC_P256, level).fold(
                onSuccess = { meta -> promise.resolve(Base64.encodeToString(meta.publicKeyDer, Base64.NO_WRAP)) },
                onFailure = { err -> promise.reject("E_VAULT_KEY", err.message, err) },
            )
        }
    }

    @ReactMethod
    public fun signWithVault(alias: String, payloadBase64: String, promptTitle: String?, promise: Promise) {
        val active = client ?: return promise.reject("E_NOT_INITIALIZED", "Call AppArmorX.initialize() first")
        val payload = Base64.decode(payloadBase64, Base64.DEFAULT)
        scope.launch {
            active.vault.sign(
                alias = alias,
                payload = payload,
                promptConfig = promptTitle?.let { BiometricPromptConfig(title = it) },
            ).fold(
                onSuccess = { res -> promise.resolve(Base64.encodeToString(res.signatureDer, Base64.NO_WRAP)) },
                onFailure = { err -> promise.reject("E_VAULT_SIGN", err.message, err) },
            )
        }
    }

    @ReactMethod
    public fun encryptWithVault(
        alias: String,
        plaintextBase64: String,
        associatedDataBase64: String?,
        protection: String,
        promptTitle: String?,
        promise: Promise,
    ) {
        val active = client ?: return promise.reject("E_NOT_INITIALIZED", "Call AppArmorX.initialize() first")
        val plaintext = Base64.decode(plaintextBase64, Base64.DEFAULT)
        val aad = if (associatedDataBase64.isNullOrBlank()) ByteArray(0) else Base64.decode(associatedDataBase64, Base64.DEFAULT)
        val level = KeyProtectionLevel.entries.firstOrNull { it.name == protection }
            ?: KeyProtectionLevel.HARDWARE_PREFERRED
        scope.launch {
            active.vault.encrypt(
                alias = alias,
                plaintext = plaintext,
                associatedData = aad,
                protection = level,
                promptConfig = promptTitle?.let { BiometricPromptConfig(title = it) },
            ).fold(
                onSuccess = { res -> promise.resolve(Base64.encodeToString(res.ciphertext, Base64.NO_WRAP)) },
                onFailure = { err -> promise.reject("E_VAULT_ENCRYPT", err.message, err) },
            )
        }
    }

    @ReactMethod
    public fun decryptWithVault(
        alias: String,
        ciphertextBase64: String,
        associatedDataBase64: String?,
        promptTitle: String?,
        promise: Promise,
    ) {
        val active = client ?: return promise.reject("E_NOT_INITIALIZED", "Call AppArmorX.initialize() first")
        val ciphertext = Base64.decode(ciphertextBase64, Base64.DEFAULT)
        val aad = if (associatedDataBase64.isNullOrBlank()) ByteArray(0) else Base64.decode(associatedDataBase64, Base64.DEFAULT)
        scope.launch {
            active.vault.decrypt(
                alias = alias,
                ciphertext = ciphertext,
                associatedData = aad,
                promptConfig = promptTitle?.let { BiometricPromptConfig(title = it) },
            ).fold(
                onSuccess = { res -> promise.resolve(Base64.encodeToString(res, Base64.NO_WRAP)) },
                onFailure = { err -> promise.reject("E_VAULT_DECRYPT", err.message, err) },
            )
        }
    }

    @ReactMethod
    public fun attestRequest(
        method: String,
        canonicalPathWithQuery: String,
        bodyBase64: String,
        epochSeconds: Double,
        nonceUuid: String,
        promise: Promise,
    ) {
        val active = client ?: return promise.reject("E_NOT_INITIALIZED", "Call AppArmorX.initialize() first")
        val body = if (bodyBase64.isBlank()) ByteArray(0) else Base64.decode(bodyBase64, Base64.DEFAULT)
        val binding = RequestBinding.compute(method, canonicalPathWithQuery, epochSeconds.toLong(), nonceUuid, body)
        scope.launch {
            val out = Arguments.createMap().apply {
                putString("timestamp", binding.epochSeconds.toString())
                putString("nonce", binding.nonceUuid)
                putString("requestHash", binding.requestHashBase64Url)
            }
            when (val res = active.attestation.attestRequest(binding)) {
                is AttestationResult.Success -> {
                    out.putString("outcome", "SUCCESS")
                    out.putString("platform", res.platform)
                    out.putString("tokenOrAssertion", res.tokenOrAssertion)
                    out.putString("keyId", res.keyId)
                    out.putString("errorReason", null)
                }
                is AttestationResult.Unavailable -> {
                    out.putString("outcome", "UNAVAILABLE")
                    out.putString("platform", res.platform)
                    out.putString("tokenOrAssertion", null)
                    out.putString("keyId", null)
                    out.putString("errorReason", res.reason)
                }
                is AttestationResult.Failure -> {
                    out.putString("outcome", "FAILURE")
                    out.putString("platform", res.platform)
                    out.putString("tokenOrAssertion", null)
                    out.putString("keyId", null)
                    out.putString("errorReason", res.reason)
                }
            }
            promise.resolve(out)
        }
    }

    private fun ReadableMap.getStringOrEmpty(key: String): String =
        if (hasKey(key) && !isNull(key)) getString(key).orEmpty() else ""

    private fun ReadableMap.getOptionalString(key: String): String? =
        if (hasKey(key) && !isNull(key)) getString(key) else null
}
