package com.apparmorx.attest

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.lang.reflect.Proxy
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.resume

public interface PlayIntegrityClient {
    public suspend fun prepare(cloudProjectNumber: Long): Result<Unit>
    public suspend fun requestToken(requestHashBase64Url: String): Result<String>
}

/**
 * Android Play Integrity Standard API provider.
 *
 * Uses Google Play Integrity (`StandardIntegrityManager`) when bundled and Play Services are
 * available; on de-Googled / AOSP / missing-GMS devices it always returns
 * [AttestationResult.Unavailable] and never manufactures fake integrity tokens.
 */
public class PlayIntegrityAttestationProvider(
    private val cloudProjectNumber: Long,
    private val keyId: String? = null,
    private val client: PlayIntegrityClient,
) : AttestationProvider {
    public constructor(
        context: Context,
        cloudProjectNumber: Long,
        keyId: String? = null,
    ) : this(
        cloudProjectNumber = cloudProjectNumber,
        keyId = keyId,
        client = ReflectionPlayIntegrityClient(context.applicationContext ?: context),
    )
    override val platformId: String = AttestationHeaders.PLATFORM_ANDROID_PLAY_INTEGRITY

    private val prepared = AtomicReference(false)

    override suspend fun warmUp() {
        if (cloudProjectNumber <= 0L) return
        val res = client.prepare(cloudProjectNumber)
        if (res.isSuccess) {
            prepared.set(true)
        }
    }

    override suspend fun attestRequest(context: CanonicalRequestBinding): AttestationResult {
        if (cloudProjectNumber <= 0L) {
            return AttestationResult.Unavailable(
                platform = platformId,
                reason = "invalid-cloud-project-number",
                binding = context,
            )
        }
        if (!prepared.get()) {
            val prep = client.prepare(cloudProjectNumber)
            if (prep.isFailure) {
                val err = prep.exceptionOrNull()
                return if (err is PlayIntegrityUnavailableException) {
                    AttestationResult.Unavailable(platformId, err.reason, context)
                } else {
                    AttestationResult.Unavailable(
                        platform = platformId,
                        reason = err?.message ?: "play-integrity-prepare-failed",
                        binding = context,
                    )
                }
            }
            prepared.set(true)
        }

        val tokenResult = client.requestToken(context.requestHashBase64Url)
        return tokenResult.fold(
            onSuccess = { token ->
                AttestationResult.Success(
                    platform = platformId,
                    tokenOrAssertion = token,
                    keyId = keyId,
                    binding = context,
                )
            },
            onFailure = { err ->
                if (err is PlayIntegrityUnavailableException) {
                    AttestationResult.Unavailable(platformId, err.reason, context)
                } else {
                    AttestationResult.Failure(
                        platform = platformId,
                        reason = err.message ?: "play-integrity-request-failed",
                        binding = context,
                    )
                }
            },
        )
    }
}

public class PlayIntegrityUnavailableException(
    public val reason: String,
    cause: Throwable? = null,
) : Exception(reason, cause)

internal class ReflectionPlayIntegrityClient(
    private val appContext: Context,
) : PlayIntegrityClient {
    private val tokenProviderRef = AtomicReference<Any?>(null)

    override suspend fun prepare(cloudProjectNumber: Long): Result<Unit> = runCatching {
        val factoryClass = try {
            Class.forName("com.google.android.play.core.integrity.IntegrityManagerFactory")
        } catch (t: Throwable) {
            throw PlayIntegrityUnavailableException("play-integrity-sdk-absent", t)
        }
        val standardManager = factoryClass.getMethod("createStandard", Context::class.java)
            .invoke(null, appContext)
            ?: throw PlayIntegrityUnavailableException("standard-integrity-manager-null")

        val reqClass = Class.forName(
            "com.google.android.play.core.integrity.StandardIntegrityManager\$PrepareIntegrityTokenRequest",
        )
        val builder = reqClass.getMethod("builder").invoke(null)
        builder.javaClass.getMethod("setCloudProjectNumber", Long::class.javaPrimitiveType)
            .invoke(builder, cloudProjectNumber)
        val prepareReq = builder.javaClass.getMethod("build").invoke(builder)

        val task = standardManager.javaClass.getMethod("prepareIntegrityToken", reqClass)
            .invoke(standardManager, prepareReq)
            ?: throw PlayIntegrityUnavailableException("prepare-task-null")

        val tokenProvider = awaitGmsTask(task)
        tokenProviderRef.set(tokenProvider)
    }

    override suspend fun requestToken(requestHashBase64Url: String): Result<String> = runCatching {
        val provider = tokenProviderRef.get()
            ?: throw PlayIntegrityUnavailableException("play-integrity-not-prepared")

        val reqClass = Class.forName(
            "com.google.android.play.core.integrity.StandardIntegrityManager\$StandardIntegrityTokenRequest",
        )
        val builder = reqClass.getMethod("builder").invoke(null)
        builder.javaClass.getMethod("setRequestHash", String::class.java)
            .invoke(builder, requestHashBase64Url)
        val req = builder.javaClass.getMethod("build").invoke(builder)

        val task = provider.javaClass.getMethod("request", reqClass).invoke(provider, req)
            ?: throw PlayIntegrityUnavailableException("token-task-null")

        val response = awaitGmsTask(task)
            ?: throw PlayIntegrityUnavailableException("token-response-null")
        val token = response.javaClass.getMethod("token").invoke(response) as? String
        if (token.isNullOrBlank()) {
            throw PlayIntegrityUnavailableException("empty-integrity-token")
        }
        token
    }

    private suspend fun awaitGmsTask(task: Any): Any? = suspendCancellableCoroutine { cont ->
        try {
            val successClass = Class.forName("com.google.android.gms.tasks.OnSuccessListener")
            val failureClass = Class.forName("com.google.android.gms.tasks.OnFailureListener")
            val loader = task.javaClass.classLoader

            val successProxy = Proxy.newProxyInstance(loader, arrayOf(successClass)) { _, method, args ->
                if (method.name == "onSuccess" && cont.isActive) {
                    cont.resume(args?.firstOrNull())
                }
                null
            }
            val failureProxy = Proxy.newProxyInstance(loader, arrayOf(failureClass)) { _, method, args ->
                if (method.name == "onFailure" && cont.isActive) {
                    val t = args?.firstOrNull() as? Throwable ?: PlayIntegrityUnavailableException("gms-task-failed")
                    cont.resume(ResultFailureMarker(t))
                }
                null
            }

            task.javaClass.getMethod("addOnSuccessListener", successClass).invoke(task, successProxy)
            task.javaClass.getMethod("addOnFailureListener", failureClass).invoke(task, failureProxy)
        } catch (t: Throwable) {
            if (cont.isActive) {
                cont.resume(ResultFailureMarker(PlayIntegrityUnavailableException("gms-tasks-absent", t)))
            }
        }
    }.let { raw ->
        if (raw is ResultFailureMarker) throw raw.error
        raw
    }

    private class ResultFailureMarker(val error: Throwable)
}

/**
 * Android Keystore hardware attestation provider (API 24+).
 *
 * Encodes `X-AppArmorX-Attest` using canonical URL-safe Base64 certificate chain concatenated with
 * `~` + ECDSA-P256 SHA-256 signature over `binding.canonicalString`:
 * `<b64url(leafCert)>.<b64url(intermediateCert)>...~<b64url(signature)>`.
 */
public class AndroidKeyAttestationProvider(
    private val keyAlias: String = "com.apparmorx.attest.ec.v1",
    private val preferStrongBox: Boolean = true,
) : AttestationProvider {
    override val platformId: String = AttestationHeaders.PLATFORM_ANDROID_KEY_ATTEST

    override suspend fun attestRequest(context: CanonicalRequestBinding): AttestationResult =
        withContext(Dispatchers.IO) {
            try {
                generateAndSign(context)
            } catch (t: Throwable) {
                AttestationResult.Unavailable(
                    platform = platformId,
                    reason = t.message ?: "android-key-attestation-unavailable",
                    binding = context,
                )
            }
        }

    private fun generateAndSign(binding: CanonicalRequestBinding): AttestationResult {
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        val spec = buildSpec(keyAlias, binding.clientDataHash, preferStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
        try {
            generator.initialize(spec)
            generator.generateKeyPair()
        } catch (t: Throwable) {
            if (preferStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                generator.initialize(buildSpec(keyAlias, binding.clientDataHash, strongBox = false))
                generator.generateKeyPair()
            } else {
                throw t
            }
        }

        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val chain = keyStore.getCertificateChain(keyAlias)
            ?: return AttestationResult.Unavailable(platformId, "missing-attestation-chain", binding)
        val privateKey = keyStore.getKey(keyAlias, null) as? PrivateKey
            ?: return AttestationResult.Unavailable(platformId, "missing-private-key", binding)

        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(privateKey)
            update(binding.canonicalString.encodeToByteArray())
        }.sign()

        val encodedChain = chain.joinToString(".") { cert ->
            Base64.encodeToString(cert.encoded, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        }
        val encodedSig = Base64.encodeToString(sig, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        return AttestationResult.Success(
            platform = platformId,
            tokenOrAssertion = "$encodedChain~$encodedSig",
            keyId = keyAlias,
            binding = binding,
        )
    }

    private fun buildSpec(alias: String, challenge: ByteArray, strongBox: Boolean): KeyGenParameterSpec {
        val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge)
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        return builder.build()
    }
}

public actual fun currentEpochSeconds(): Long = System.currentTimeMillis() / 1000L
