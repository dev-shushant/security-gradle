package com.apparmorx.verifier

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.time.Duration

/**
 * [PlayIntegrityTokenDecoder] backed by Google Play Integrity API (`v1/{packageName}:decodeIntegrityToken`)
 * using standard JDK `java.net.http.HttpClient` (zero third-party HTTP dependencies).
 *
 * Also exposes [parsePayloadJson] to parse both Google API `tokenPayloadExternal` payloads and
 * locally decrypted JWE+JWS Play Integrity JSON payloads via [PlayIntegrityVerifier.decryptLocalJweAndVerifyJws].
 */
public class PlayIntegrityGoogleApiClient(
    private val packageName: String,
    private val accessTokenProvider: suspend () -> String,
    private val apiBaseUrl: String = DEFAULT_API_BASE_URL,
    private val httpClient: HttpClient = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(10))
        .build(),
) : PlayIntegrityTokenDecoder {

    override suspend fun decode(integrityToken: String): Result<PlayIntegrityVerdict> = runCatching {
        val bearer = accessTokenProvider().trim()
        require(bearer.isNotEmpty()) { "OAuth2 access token must not be empty" }
        val encodedPkg = URLEncoder.encode(packageName, StandardCharsets.UTF_8)
        val endpoint = "${apiBaseUrl.trimEnd('/')}/v1/$encodedPkg:decodeIntegrityToken"
        val requestJson = "{\"integrity_token\":\"${integrityToken.jsonEscape()}\"}"

        val request = HttpRequest.newBuilder()
            .uri(URI.create(endpoint))
            .timeout(Duration.ofSeconds(15))
            .header("Authorization", "Bearer $bearer")
            .header("Content-Type", "application/json; charset=utf-8")
            .POST(HttpRequest.BodyPublishers.ofString(requestJson))
            .build()

        val response = withContext(Dispatchers.IO) {
            httpClient.send(request, HttpResponse.BodyHandlers.ofString())
        }
        if (response.statusCode() !in 200..299) {
            error("Play Integrity HTTP ${response.statusCode()}: ${response.body()}")
        }
        parseApiResponseJson(response.body())
    }

    public companion object {
        public const val DEFAULT_API_BASE_URL: String = "https://playintegrity.googleapis.com"

        @Suppress("UNCHECKED_CAST")
        public fun parseApiResponseJson(responseJson: String): PlayIntegrityVerdict {
            val root = JsonMiniParser(responseJson).parseObject()
            val payload = (root["tokenPayloadExternal"] as? Map<String, Any?>) ?: root
            return parsePayloadMap(payload)
        }

        public fun parsePayloadJson(payloadJson: String): PlayIntegrityVerdict {
            val root = JsonMiniParser(payloadJson).parseObject()
            return parsePayloadMap(root)
        }

        @Suppress("UNCHECKED_CAST")
        private fun parsePayloadMap(payload: Map<String, Any?>): PlayIntegrityVerdict {
            val requestDetails = payload["requestDetails"] as? Map<String, Any?>
                ?: error("Missing requestDetails in Play Integrity payload")
            val appIntegrity = payload["appIntegrity"] as? Map<String, Any?> ?: emptyMap()
            val deviceIntegrity = payload["deviceIntegrity"] as? Map<String, Any?> ?: emptyMap()

            val pkg = requestDetails["requestPackageName"]?.toString().orEmpty()
            val reqHash = requestDetails["requestHash"]?.toString().orEmpty()
            val timestampMillis = when (val ts = requestDetails["timestampMillis"]) {
                is Number -> ts.toLong()
                is String -> ts.toLongOrNull() ?: 0L
                else -> 0L
            }
            val appVerdict = appIntegrity["appRecognitionVerdict"]?.toString().orEmpty()
            val certs = (appIntegrity["certificateSha256Digest"] as? List<*>)
                ?.mapNotNull { it?.toString() }
                ?.toSet()
                .orEmpty()
            val deviceVerdicts = (deviceIntegrity["deviceRecognitionVerdict"] as? List<*>)
                ?.mapNotNull { it?.toString() }
                ?.toSet()
                .orEmpty()

            return PlayIntegrityVerdict(
                requestPackageName = pkg,
                requestHash = reqHash,
                timestampMillis = timestampMillis,
                appRecognitionVerdict = appVerdict,
                deviceRecognitionVerdicts = deviceVerdicts,
                certificateSha256Digests = certs,
            )
        }
    }
}
