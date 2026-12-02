package com.apparmorx.pinning

import com.apparmorx.policy.PinManifest
import java.net.Socket
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager

/**
 * JVM/Android [X509ExtendedTrustManager] that first validates the platform trust chain via [delegate]
 * and then enforces dynamic SPKI pins from [manifestProvider].
 */
public class AppArmorXPinningTrustManager(
    private val delegate: X509TrustManager = defaultPlatformTrustManager(),
    private val manifestProvider: () -> PinManifest?,
    private val failureMode: PinFailureMode = PinFailureMode.FAIL_CLOSED,
    private val clockEpochSec: () -> Long = { System.currentTimeMillis() / 1000L },
    private val onEvaluation: (PinEvaluationResult) -> Unit = {},
) : X509ExtendedTrustManager() {

    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        delegate.checkClientTrusted(chain, authType)
    }

    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) {
        if (delegate is X509ExtendedTrustManager) {
            delegate.checkClientTrusted(chain, authType, socket)
        } else {
            delegate.checkClientTrusted(chain, authType)
        }
    }

    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) {
        if (delegate is X509ExtendedTrustManager) {
            delegate.checkClientTrusted(chain, authType, engine)
        } else {
            delegate.checkClientTrusted(chain, authType)
        }
    }

    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        if (chain.isNullOrEmpty()) throw CertificateException("Empty server certificate chain")
        delegate.checkServerTrusted(chain, authType)
        val host = currentHostFallback(chain) ?: return
        enforcePins(host, chain)
    }

    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) {
        if (chain.isNullOrEmpty()) throw CertificateException("Empty server certificate chain")
        if (delegate is X509ExtendedTrustManager) {
            delegate.checkServerTrusted(chain, authType, socket)
        } else {
            delegate.checkServerTrusted(chain, authType)
        }
        val host = (socket as? SSLSocket)?.handshakeSession?.peerHost
            ?: socket?.inetAddress?.hostName
            ?: currentHostFallback(chain)
            ?: return
        enforcePins(host, chain)
    }

    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) {
        if (chain.isNullOrEmpty()) throw CertificateException("Empty server certificate chain")
        if (delegate is X509ExtendedTrustManager) {
            delegate.checkServerTrusted(chain, authType, engine)
        } else {
            delegate.checkServerTrusted(chain, authType)
        }
        val host = engine?.handshakeSession?.peerHost ?: engine?.peerHost ?: currentHostFallback(chain) ?: return
        enforcePins(host, chain)
    }

    /** Hostname-aware entry point compatible with Android `X509TrustManagerExtensions` & OkHttp. */
    public fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        host: String,
    ): List<X509Certificate> {
        if (chain.isNullOrEmpty()) throw CertificateException("Empty server certificate chain for $host")
        delegate.checkServerTrusted(chain, authType)
        enforcePins(host, chain)
        return chain.toList()
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = delegate.acceptedIssuers

    private fun enforcePins(host: String, chain: Array<out X509Certificate>?) {
        val certs = chain?.toList().orEmpty()
        if (certs.isEmpty()) {
            throw CertificateException("Empty server certificate chain for $host")
        }
        val spkiPins = certs.mapNotNull { cert -> SpkiExtractor.spkiSha256Base64(cert.encoded) }
        val result = PinEvaluator.evaluate(
            host = host,
            chainSpkiSha256Base64 = spkiPins,
            manifest = manifestProvider(),
            nowEpochSec = clockEpochSec(),
            failureMode = failureMode,
        )
        onEvaluation(result)
        when (result) {
            is PinEvaluationResult.Mismatch -> if (result.enforced) {
                throw CertificateException("AppArmorX SPKI pin mismatch for $host")
            }
            is PinEvaluationResult.ManifestExpired -> if (result.enforced) {
                throw CertificateException("AppArmorX PinManifest expired for $host")
            }
            is PinEvaluationResult.Matched,
            is PinEvaluationResult.BypassedEmergency,
            is PinEvaluationResult.UnpinnedHost,
            -> Unit
        }
    }

    private fun currentHostFallback(chain: Array<out X509Certificate>?): String? {
        val leaf = chain?.firstOrNull() ?: return null
        val dn = leaf.subjectX500Principal?.name ?: return null
        val cnPart = dn.split(',').firstOrNull { it.trim().startsWith("CN=", ignoreCase = true) } ?: return null
        return cnPart.substringAfter('=').trim().takeIf { it.isNotEmpty() }
    }

    public companion object {
        public fun defaultPlatformTrustManager(): X509TrustManager {
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            tmf.init(null as KeyStore?)
            return tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
        }
    }
}
