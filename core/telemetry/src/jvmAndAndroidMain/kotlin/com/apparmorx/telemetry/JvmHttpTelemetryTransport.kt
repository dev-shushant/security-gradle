package com.apparmorx.telemetry

import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocketFactory

/**
 * Synchronous, non-redirecting HTTPS [TelemetryTransport] for Android and JVM using `HttpsURLConnection`.
 *
 * Designed to be called from background worker threads (never main/UI threads). Signs the exact UTF-8
 * payload bytes with `X-AppArmorX-Signature: sha256=<hex>` matching `HmacTelemetryVerifier`.
 */
public class JvmHttpTelemetryTransport(
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val connectTimeoutMs: Int = 5_000,
    private val readTimeoutMs: Int = 5_000,
    private val sslSocketFactory: SSLSocketFactory? = null,
    internal val allowInsecureLoopbackForTesting: Boolean = false,
) : TelemetryTransport {

    override fun sendHttpsPost(
        url: String,
        jsonBody: String,
        hmacKey: String,
        headers: Map<String, String>,
    ) {
        val trimmedUrl = url.trim()
        val uri = URI(trimmedUrl)
        val scheme = uri.scheme?.lowercase()
        val isLoopback = uri.host == "127.0.0.1" || uri.host == "localhost"
        val allowedScheme = scheme == "https" || (allowInsecureLoopbackForTesting && scheme == "http" && isLoopback)
        require(allowedScheme && !uri.host.isNullOrBlank() && uri.userInfo == null && uri.fragment == null) {
            "Telemetry endpoint must be HTTPS without credentials or fragments"
        }
        headers.forEach { (name, value) -> validateTelemetryHeader(name, value) }

        val bodyBytes = jsonBody.encodeToByteArray()
        val timestampSec = (clockMs() / 1000L).toString()
        val customSocketFactory = this@JvmHttpTelemetryTransport.sslSocketFactory
        val connection = (uri.toURL().openConnection() as HttpURLConnection).apply {
            if (this is HttpsURLConnection && customSocketFactory != null) {
                this.sslSocketFactory = customSocketFactory
            }
            instanceFollowRedirects = false
            requestMethod = "POST"
            doOutput = true
            connectTimeout = connectTimeoutMs
            readTimeout = readTimeoutMs
            setRequestProperty("Content-Type", "application/json; charset=utf-8")
            setRequestProperty(TelemetryHeaders.TIMESTAMP, timestampSec)
            if (hmacKey.isNotEmpty()) {
                setRequestProperty(TelemetryHeaders.SIGNATURE, TelemetryHeaders.computeSignatureHeader(hmacKey, bodyBytes))
            }
            headers.forEach { (name, value) -> setRequestProperty(name, value) }
        }
        try {
            connection.outputStream.use { out ->
                out.write(bodyBytes)
            }
            val code = connection.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("Telemetry endpoint returned HTTP $code")
            }
        } catch (io: IOException) {
            throw IllegalStateException("Telemetry HTTPS POST failed: ${io.message}", io)
        } finally {
            connection.disconnect()
        }
    }
}
