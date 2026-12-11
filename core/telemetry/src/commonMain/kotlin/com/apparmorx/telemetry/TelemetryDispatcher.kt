package com.apparmorx.telemetry

import kotlin.math.min

/** Platform or Ktor HTTP transport for delivering signed telemetry events. */
public fun interface TelemetryTransport {
    public fun sendHttpsPost(
        url: String,
        jsonBody: String,
        hmacKey: String,
        headers: Map<String, String>,
    )
}

/**
 * Multiplatform offline-resilient telemetry dispatcher with exponential backoff and circuit breaker.
 * Disabled unless the app owner explicitly supplies an HTTPS endpoint.
 */
public class TelemetryDispatcher(
    private val queue: OfflineEventQueue,
    private val transport: TelemetryTransport,
    private val clockMs: () -> Long,
    public val flushBatchSize: Int = DEFAULT_FLUSH_BATCH_SIZE,
) {
    private val stateLock = TelemetryLock()

    public var consecutiveFailures: Int = 0
        private set

    public var circuitBreakerUntilMs: Long = 0L
        private set

    public fun dispatchOrQueue(
        endpoint: String,
        jsonBody: String,
        hmacKey: String = "",
        headers: Map<String, String> = emptyMap(),
    ) {
        val trimmed = endpoint.trim()
        require(trimmed.startsWith("https://")) { "Telemetry endpoint must be HTTPS" }
        headers.forEach { (name, value) -> validateTelemetryHeader(name, value) }

        val now = clockMs()
        val open = stateLock.withLock { now < circuitBreakerUntilMs }
        if (open) {
            queue.enqueue(jsonBody)
            return
        }

        try {
            transport.sendHttpsPost(trimmed, jsonBody, hmacKey, headers)
            stateLock.withLock {
                consecutiveFailures = 0
                circuitBreakerUntilMs = 0L
            }
            flushQueuedEvents(trimmed, hmacKey, headers)
        } catch (_: Exception) {
            handleFailure(jsonBody, now)
        }
    }

    public fun flushQueuedEvents(
        endpoint: String,
        hmacKey: String = "",
        headers: Map<String, String> = emptyMap(),
    ) {
        val trimmed = endpoint.trim()
        if (!trimmed.startsWith("https://")) return
        val now = clockMs()
        val open = stateLock.withLock { now < circuitBreakerUntilMs }
        if (open) return

        val batch = queue.popBatch(flushBatchSize)
        for ((index, queuedEvent) in batch.withIndex()) {
            try {
                transport.sendHttpsPost(trimmed, queuedEvent, hmacKey, headers)
            } catch (_: Exception) {
                for (remaining in batch.subList(index, batch.size)) {
                    queue.enqueue(remaining)
                }
                stateLock.withLock {
                    val failures = ++consecutiveFailures
                    circuitBreakerUntilMs = now + calculateBackoff(failures)
                }
                break
            }
        }
    }

    private fun handleFailure(jsonBody: String, nowMs: Long) {
        queue.enqueue(jsonBody)
        stateLock.withLock {
            val failures = ++consecutiveFailures
            if (failures >= CIRCUIT_BREAKER_THRESHOLD) {
                circuitBreakerUntilMs = nowMs + calculateBackoff(failures)
            }
        }
    }

    public fun calculateBackoff(failures: Int): Long {
        val exponent = min(failures - 1, 6).coerceAtLeast(0)
        val delay = BASE_BACKOFF_MS * (1L shl exponent)
        return min(delay, MAX_BACKOFF_MS)
    }

    public fun resetStateForTesting() {
        stateLock.withLock {
            consecutiveFailures = 0
            circuitBreakerUntilMs = 0L
        }
    }

    public companion object {
        public const val BASE_BACKOFF_MS: Long = 5_000L
        public const val MAX_BACKOFF_MS: Long = 300_000L
        public const val CIRCUIT_BREAKER_THRESHOLD: Int = 5
        public const val DEFAULT_FLUSH_BATCH_SIZE: Int = 5
    }
}
