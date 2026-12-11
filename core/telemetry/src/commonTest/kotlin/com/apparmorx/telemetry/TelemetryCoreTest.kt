package com.apparmorx.telemetry

import com.apparmorx.core.model.EnforcementAction
import com.apparmorx.core.model.EnforcementPolicy
import com.apparmorx.core.model.EvidenceItem
import com.apparmorx.core.model.ProtectionState
import com.apparmorx.core.model.SecuritySnapshot
import com.apparmorx.core.model.Status
import com.apparmorx.core.model.TelemetryDetail
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class TelemetryCoreTest {
    private val env = TelemetryEvents.Environment(
        applicationId = "com.example.shop",
        appVersionName = "4.2.1",
        appVersionCode = 421L,
        debuggable = false,
        osVersion = 35,
        abi = "arm64-v8a",
        manufacturer = "Google",
        model = "Pixel 7 Pro",
        securityPatch = "2026-09-05",
        installer = "com.android.vending",
    )

    private val snapshot = SecuritySnapshot(
        checkedAtMillis = 1_000L,
        policySequence = 7L,
        evidence = listOf(
            EvidenceItem(checkId = "policy", status = Status.CLEAR),
            EvidenceItem(checkId = "native-hook-library", status = Status.DETECTED),
            EvidenceItem(checkId = "native-selinux", status = Status.UNAVAILABLE),
            EvidenceItem(checkId = "network-cleartext-permitted", status = Status.DETECTED, isAdvisory = true),
        ),
        enforcement = EnforcementPolicy(EnforcementAction.BLOCK_SCREEN, enforceIndeterminate = false),
    )

    @Test
    fun hmacSha256MatchesRfc4231TestVectors() {
        // RFC 4231 Test Case 1: Key = 20 bytes of 0x0b, Data = "Hi There"
        val key1 = ByteArray(20) { 0x0b }
        val data1 = "Hi There".encodeToByteArray()
        assertEquals(
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            HmacSha256.macHex(key1, data1),
        )

        // RFC 4231 Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?"
        assertEquals(
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            HmacSha256.macHex("Jefe".encodeToByteArray(), "what do ya want for nothing?".encodeToByteArray()),
        )
    }

    @Test
    fun standardMinimalExtendedDetailLevelsAndRedaction() {
        val standard = TelemetryEvents.build("evt-1", 1_700_000_000_000L, snapshot, ProtectionState.RESTRICTED, env, TelemetryDetail.STANDARD).toJson()
        for (expected in listOf(
            "\"schemaVersion\":2", "\"eventType\":\"incident\"", "\"eventId\":\"evt-1\"",
            "\"applicationId\":\"com.example.shop\"", "\"appVersionName\":\"4.2.1\"",
            "\"protectionState\":\"RESTRICTED\"", "\"enforcementAction\":\"BLOCK_SCREEN\"",
            "\"detectedChecks\":[\"native-hook-library\"]", "\"unavailableChecks\":[\"native-selinux\"]",
            "\"advisoryFindings\":[\"network-cleartext-permitted\"]",
        )) {
            assertTrue(standard.contains(expected), "Missing $expected in $standard")
        }
        assertFalse(standard.contains("Pixel 7 Pro"))

        val minimal = TelemetryEvents.build("evt-1", 1_700_000_000_000L, snapshot, ProtectionState.RESTRICTED, env, TelemetryDetail.MINIMAL).toJson()
        for (absent in listOf("appVersionName", "protectionState", "manufacturer", "model", "securityPatch", "installer", "checks")) {
            assertFalse(minimal.contains("\"$absent\""), "MINIMAL must omit $absent")
        }

        val extended = TelemetryEvents.build("evt-1", 1_700_000_000_000L, snapshot, ProtectionState.RESTRICTED, env, TelemetryDetail.EXTENDED).toJson()
        for (expected in listOf("\"manufacturer\":\"Google\"", "\"model\":\"Pixel 7 Pro\"", "\"checks\":{")) {
            assertTrue(extended.contains(expected))
        }
        val lower = extended.lowercase()
        for (banned in listOf("android_id", "imei", "serial", "advertising", "ssaid", "email", "location")) {
            assertFalse(lower.contains(banned))
        }
    }

    @Test
    fun jsonEscapesHostileInputsAndRejectsReservedHeaders() {
        val hostile = env.copy(model = "Pixel \"7\"\n\\Pro</script>")
        val json = TelemetryEvents.build("e", 0L, snapshot, ProtectionState.RESTRICTED, hostile, TelemetryDetail.EXTENDED).toJson()
        assertTrue(json.contains("\"model\":\"Pixel \\\"7\\\"\\n\\\\Pro</script>\""))
        assertFalse(json.contains('\n'))

        for (reserved in listOf("Host", "Content-Type", "Content-Length", "X-AppArmorX-Signature", "x-apparmorx-timestamp", "Bad Name")) {
            assertFailsWith<IllegalArgumentException> {
                validateTelemetryHeader(reserved, "v")
            }
        }
        validateTelemetryHeader("X-Api-Key", "abc123")
    }

    @Test
    fun offlineQueueEnforcesFifoCapacityAndSanitizesNewlines() {
        val queue = OfflineEventQueue(InMemoryQueueStorage(), maxCapacity = 3)
        queue.enqueue("{\"id\":1}\n")
        queue.enqueue("{\"id\":2}")
        queue.enqueue("{\"id\":3}")
        queue.enqueue("{\"id\":4}")
        assertEquals(3, queue.size())
        assertEquals(listOf("{\"id\":2}", "{\"id\":3}"), queue.popBatch(2))
        assertEquals(1, queue.size())
        assertEquals(listOf("{\"id\":4}"), queue.popBatch(5))
        assertEquals(0, queue.size())
    }

    @Test
    fun circuitBreakerTripsBackoffAndFlushesOnRecovery() {
        val queue = OfflineEventQueue(InMemoryQueueStorage())
        var now = 10_000L
        var shouldFail = true
        val delivered = mutableListOf<String>()

        val dispatcher = TelemetryDispatcher(
            queue = queue,
            clockMs = { now },
            transport = TelemetryTransport { _, jsonBody, hmacKey, _ ->
                if (shouldFail) error("offline")
                delivered += "$hmacKey|$jsonBody"
            },
        )

        repeat(5) {
            dispatcher.dispatchOrQueue("https://secops.example.com/events", "{\"n\":$it}", "secret")
            now += 1L
        }
        assertEquals(5, dispatcher.consecutiveFailures)
        assertTrue(dispatcher.circuitBreakerUntilMs > now)
        assertEquals(5, queue.size())

        // While circuit breaker is open, new events queue without calling transport
        dispatcher.dispatchOrQueue("https://secops.example.com/events", "{\"n\":5}", "secret")
        assertEquals(6, queue.size())
        assertTrue(delivered.isEmpty())

        // Advance past backoff and recover
        now = dispatcher.circuitBreakerUntilMs + 1L
        shouldFail = false
        dispatcher.dispatchOrQueue("https://secops.example.com/events", "{\"n\":6}", "secret")
        assertEquals(0, dispatcher.consecutiveFailures)
        // Live event + batch of 5 flushed
        assertEquals(6, delivered.size)
        assertEquals(1, queue.size())
    }

    @Test
    fun otlpExporterBuildsValidResourceLogsJsonAndDispatchesViaSink() {
        val event = TelemetryEvents.build("evt-otlp-1", 1_700_000_000_000L, snapshot, ProtectionState.RESTRICTED, env, TelemetryDetail.STANDARD)
        val otlpJson = OtlpLogExporter.toOtlpLogsJson(event, serviceName = "payments-app")
        for (expected in listOf(
            "\"resourceLogs\":[",
            "\"scopeLogs\":[",
            "\"logRecords\":[",
            "\"service.name\"",
            "\"payments-app\"",
            "\"severityNumber\":17",
            "\"severityText\":\"ERROR\"",
            "\"timeUnixNano\":\"1700000000000000000\"",
            "\"apparmorx.detected_checks\"",
            "native-hook-library",
        )) {
            assertTrue(otlpJson.contains(expected), "Missing $expected in $otlpJson")
        }

        val queue = OfflineEventQueue(InMemoryQueueStorage())
        val delivered = mutableListOf<String>()
        val dispatcher = TelemetryDispatcher(
            queue = queue,
            clockMs = { 1_700_000_000_000L },
            transport = TelemetryTransport { url, body, _, _ ->
                delivered += "$url|$body"
            },
        )
        val sink = OtlpTelemetrySink(
            endpoint = "https://otel.example.com/v1/logs",
            dispatcher = dispatcher,
            applicationId = "com.example.shop",
            serviceName = "payments-app",
        )
        sink.onEvent(event)
        assertEquals(1, delivered.size)
        assertTrue(delivered.single().startsWith("https://otel.example.com/v1/logs|{\"resourceLogs\":"))

        // Blank endpoint is an explicit no-op (never queues or sends)
        val quietQueue = OfflineEventQueue(InMemoryQueueStorage())
        val quietSink = OtlpTelemetrySink(
            endpoint = "   ",
            dispatcher = TelemetryDispatcher(quietQueue, { _, _, _, _ -> error("must not send") }, { 1L }),
            applicationId = "com.example.shop",
        )
        quietSink.onEvent(event)
        assertEquals(0, quietQueue.size())

        // Non-HTTPS endpoint rejected even if configured accidentally
        assertFailsWith<IllegalArgumentException> {
            dispatcher.dispatchOrQueue("http://insecure.example.com/v1/logs", otlpJson, "secret")
        }

        // Signature header format matches HmacTelemetryVerifier ("sha256=" + hmac over raw bodyBytes)
        val bodyBytes = otlpJson.encodeToByteArray()
        val sigHeader = TelemetryHeaders.computeSignatureHeader("my-secret", bodyBytes)
        assertTrue(sigHeader.startsWith("sha256="))
        assertEquals("sha256=${HmacSha256.macHex("my-secret".encodeToByteArray(), bodyBytes)}", sigHeader)
    }
}
