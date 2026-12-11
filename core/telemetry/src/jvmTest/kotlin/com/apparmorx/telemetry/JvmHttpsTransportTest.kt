package com.apparmorx.telemetry

import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class JvmHttpsTransportTest {
    @Test
    fun jvmTransportEnforcesHttpsRejectsReservedHeadersAndValidatesResponses() {
        val transport = JvmHttpTelemetryTransport(clockMs = { 1_750_000_000_000L })

        // Rejects non-HTTPS endpoints
        assertFailsWith<IllegalArgumentException> {
            transport.sendHttpsPost("http://collector.example.com/v1/logs", "{}", "secret", emptyMap())
        }

        // Rejects reserved headers that could spoof AppArmorX signatures
        assertFailsWith<IllegalArgumentException> {
            transport.sendHttpsPost(
                "https://collector.example.com/v1/logs",
                "{}",
                "secret",
                mapOf("X-AppArmorX-Signature" to "forged"),
            )
        }

        // Rejects non-2xx HTTP status or redirects via explicit URI/handler tests
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        var capturedSignature: String? = null
        var capturedTimestamp: String? = null
        var capturedCustomHeader: String? = null
        var capturedBody: String? = null
        server.createContext("/v1/logs") { exchange ->
            capturedSignature = exchange.requestHeaders.getFirst(TelemetryHeaders.SIGNATURE)
            capturedTimestamp = exchange.requestHeaders.getFirst(TelemetryHeaders.TIMESTAMP)
            capturedCustomHeader = exchange.requestHeaders.getFirst("X-Tenant-Id")
            capturedBody = exchange.requestBody.readBytes().decodeToString()
            exchange.sendResponseHeaders(204, -1)
            exchange.close()
        }
        server.createContext("/redirect") { exchange ->
            exchange.responseHeaders.set("Location", "https://evil.example.com/")
            exchange.sendResponseHeaders(302, -1)
            exchange.close()
        }
        server.start()
        try {
            val localTransport = JvmHttpTelemetryTransport(
                clockMs = { 1_750_000_000_000L },
                allowInsecureLoopbackForTesting = true,
            )
            val payload = """{"resourceLogs":[]}"""
            localTransport.sendHttpsPost(
                url = "http://127.0.0.1:${server.address.port}/v1/logs",
                jsonBody = payload,
                hmacKey = "hmac-key-123",
                headers = mapOf("X-Tenant-Id" to "tenant-a"),
            )
            assertEquals(payload, capturedBody)
            assertEquals("1750000000", capturedTimestamp)
            assertEquals("tenant-a", capturedCustomHeader)
            assertEquals(
                TelemetryHeaders.computeSignatureHeader("hmac-key-123", payload.encodeToByteArray()),
                capturedSignature,
            )

            // 302 redirect must throw (never follow redirects automatically)
            assertFailsWith<IllegalStateException> {
                localTransport.sendHttpsPost(
                    url = "http://127.0.0.1:${server.address.port}/redirect",
                    jsonBody = payload,
                    hmacKey = "",
                    headers = emptyMap(),
                )
            }
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun offlineQueueRemainsConsistentUnderConcurrentEnqueueAndPop() {
        val queue = OfflineEventQueue(InMemoryQueueStorage(), maxCapacity = 25)
        val pool = Executors.newFixedThreadPool(4)
        val latch = CountDownLatch(4)
        repeat(4) { worker ->
            pool.submit {
                try {
                    repeat(20) { i ->
                        queue.enqueue("""{"w":$worker,"i":$i}""")
                        if (i % 5 == 0) queue.popBatch(1)
                    }
                } finally {
                    latch.countDown()
                }
            }
        }
        assertTrue(latch.await(10, TimeUnit.SECONDS))
        pool.shutdownNow()
        assertTrue(queue.size() <= 25)
    }
}
