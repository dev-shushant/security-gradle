package com.apparmorx.verifier

import com.sun.net.httpserver.HttpExchange
import kotlinx.coroutines.runBlocking

/**
 * Framework-agnostic HTTP verification result produced by [AppArmorXHttpVerifier].
 */
public data class HttpVerificationResult(
    val httpStatus: Int,
    val allowed: Boolean,
    val outcome: VerifiedRequestOutcome,
    val jsonBody: String,
)

/**
 * Minimal single-call HTTP middleware/adapter over [AppArmorXRequestVerifier] for Ktor Server,
 * Spring Boot filters/interceptors (`verifyHttpRequestBlocking`), Servlets, or JDK [HttpExchange].
 */
public class AppArmorXHttpVerifier(
    private val requestVerifier: AppArmorXRequestVerifier,
) {
    public suspend fun verifyHttpRequest(
        method: String,
        pathWithQuery: String,
        bodyBytes: ByteArray,
        headers: Map<String, String>,
    ): HttpVerificationResult {
        val outcome = requestVerifier.verifyRequest(
            method = method,
            canonicalPathWithQuery = pathWithQuery,
            bodyBytes = bodyBytes,
            headers = headers,
        )
        return when (outcome) {
            is VerifiedRequestOutcome.Verified -> HttpVerificationResult(
                httpStatus = 200,
                allowed = true,
                outcome = outcome,
                jsonBody = "{\"allowed\":true,\"status\":\"VERIFIED\",\"platform\":\"${outcome.platform.jsonEscape()}\",\"requestHash\":\"${outcome.binding.requestHashBase64Url.jsonEscape()}\"}",
            )
            is VerifiedRequestOutcome.Unavailable -> HttpVerificationResult(
                httpStatus = 200,
                allowed = true,
                outcome = outcome,
                jsonBody = "{\"allowed\":true,\"status\":\"UNAVAILABLE\",\"platform\":\"${outcome.platform.jsonEscape()}\",\"reason\":\"${outcome.reason.jsonEscape()}\"}",
            )
            is VerifiedRequestOutcome.Rejected -> HttpVerificationResult(
                httpStatus = 403,
                allowed = false,
                outcome = outcome,
                jsonBody = "{\"allowed\":false,\"status\":\"REJECTED\",\"reason\":\"${outcome.reason.jsonEscape()}\"}",
            )
        }
    }

    /** Synchronous wrapper for Servlet / Spring MVC / JAX-RS blocking request filters. */
    public fun verifyHttpRequestBlocking(
        method: String,
        pathWithQuery: String,
        bodyBytes: ByteArray,
        headers: Map<String, String>,
    ): HttpVerificationResult = runBlocking {
        verifyHttpRequest(method, pathWithQuery, bodyBytes, headers)
    }

    /**
     * Convenience handler for JDK `com.sun.net.httpserver.HttpServer`: validates the incoming
     * request and sends a 403 JSON rejection if rejected, returning the [HttpVerificationResult] so
     * callers can short-circuit when `!result.allowed`.
     */
    public suspend fun handleJdkExchange(
        exchange: HttpExchange,
        bodyBytes: ByteArray = exchange.requestBody.readAllBytes(),
        sendRejectionResponse: Boolean = true,
    ): HttpVerificationResult {
        val headers = LinkedHashMap<String, String>()
        for ((k, values) in exchange.requestHeaders) {
            if (!values.isNullOrEmpty()) {
                headers[k] = values.first()
            }
        }
        val pathWithQuery = buildString {
            append(exchange.requestURI.rawPath.ifEmpty { "/" })
            exchange.requestURI.rawQuery?.takeIf { it.isNotEmpty() }?.let {
                append('?')
                append(it)
            }
        }
        val res = verifyHttpRequest(
            method = exchange.requestMethod,
            pathWithQuery = pathWithQuery,
            bodyBytes = bodyBytes,
            headers = headers,
        )
        if (!res.allowed && sendRejectionResponse) {
            val payload = res.jsonBody.encodeToByteArray()
            exchange.responseHeaders.set("Content-Type", "application/json")
            exchange.sendResponseHeaders(res.httpStatus, payload.size.toLong())
            exchange.responseBody.use { it.write(payload) }
        }
        return res
    }

    public fun handleJdkExchangeBlocking(
        exchange: HttpExchange,
        bodyBytes: ByteArray = exchange.requestBody.readAllBytes(),
        sendRejectionResponse: Boolean = true,
    ): HttpVerificationResult = runBlocking {
        handleJdkExchange(exchange, bodyBytes, sendRejectionResponse)
    }
}
