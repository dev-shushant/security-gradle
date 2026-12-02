package com.apparmorx.verifier

/**
 * Parsed OpenTelemetry log record extracted from AppArmorX OTLP/HTTP JSON (`ExportLogsServiceRequest`).
 */
public data class VerifiedOtlpRecord(
    val serviceName: String?,
    val applicationId: String?,
    val serviceVersion: String?,
    val eventId: String?,
    val eventType: String?,
    val policySequence: Long,
    val protectionState: String?,
    val detectedChecks: List<String>,
    val unavailableChecks: List<String>,
    val severityText: String,
    val body: String,
)

public sealed class OtlpIngestOutcome {
    public data class Accepted(val records: List<VerifiedOtlpRecord>) : OtlpIngestOutcome()
    public data class Rejected(val reason: String) : OtlpIngestOutcome()
}

/**
 * Verifies incoming OTLP/HTTP JSON payloads sent by `OtlpLogExporter` / `OtlpTelemetrySink`,
 * optionally validating `X-AppArmorX-Signature` HMAC-SHA256 authentication.
 */
public object OtlpTelemetryVerifier {

    @Suppress("UNCHECKED_CAST")
    public fun verifyAndParse(
        bodyBytes: ByteArray,
        hmacSecret: String? = null,
        signatureHeader: String? = null,
    ): OtlpIngestOutcome {
        if (!hmacSecret.isNullOrEmpty()) {
            if (!HmacTelemetryVerifier.verifySignature(hmacSecret, bodyBytes, signatureHeader)) {
                return OtlpIngestOutcome.Rejected("invalid-hmac-signature")
            }
        }
        val root = runCatching {
            JsonMiniParser(bodyBytes.decodeToString()).parseObject()
        }.getOrElse {
            return OtlpIngestOutcome.Rejected("invalid-otlp-json:${it.message}")
        }

        val resourceLogs = root["resourceLogs"] as? List<*>
            ?: return OtlpIngestOutcome.Rejected("missing-resourceLogs")
        val records = mutableListOf<VerifiedOtlpRecord>()

        for (rlAny in resourceLogs) {
            val rl = rlAny as? Map<String, Any?> ?: continue
            val resAttrs = parseAttributes((rl["resource"] as? Map<String, Any?>)?.get("attributes") as? List<*>)
            val scopeLogs = rl["scopeLogs"] as? List<*> ?: continue
            for (slAny in scopeLogs) {
                val sl = slAny as? Map<String, Any?> ?: continue
                val logRecords = sl["logRecords"] as? List<*> ?: continue
                for (lrAny in logRecords) {
                    val lr = lrAny as? Map<String, Any?> ?: continue
                    val attrs = parseAttributes(lr["attributes"] as? List<*>)
                    val bodyText = ((lr["body"] as? Map<String, Any?>)?.get("stringValue"))?.toString().orEmpty()
                    val detected = attrs["apparmorx.detected_checks"]
                        ?.split(',')
                        ?.map { it.trim() }
                        ?.filter { it.isNotEmpty() }
                        .orEmpty()
                    val unavailable = attrs["apparmorx.unavailable_checks"]
                        ?.split(',')
                        ?.map { it.trim() }
                        ?.filter { it.isNotEmpty() }
                        .orEmpty()
                    records += VerifiedOtlpRecord(
                        serviceName = resAttrs["service.name"],
                        applicationId = resAttrs["apparmorx.application_id"],
                        serviceVersion = resAttrs["service.version"],
                        eventId = attrs["apparmorx.event_id"],
                        eventType = attrs["apparmorx.event_type"],
                        policySequence = attrs["apparmorx.policy_sequence"]?.toLongOrNull() ?: 0L,
                        protectionState = attrs["apparmorx.protection_state"],
                        detectedChecks = detected,
                        unavailableChecks = unavailable,
                        severityText = lr["severityText"]?.toString().orEmpty(),
                        body = bodyText,
                    )
                }
            }
        }

        return if (records.isEmpty()) {
            OtlpIngestOutcome.Rejected("empty-otlp-logRecords")
        } else {
            OtlpIngestOutcome.Accepted(records)
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun parseAttributes(list: List<*>?): Map<String, String> {
        if (list == null) return emptyMap()
        val out = linkedMapOf<String, String>()
        for (item in list) {
            val map = item as? Map<String, Any?> ?: continue
            val key = map["key"]?.toString() ?: continue
            val valObj = map["value"] as? Map<String, Any?> ?: continue
            val strVal = valObj["stringValue"]?.toString()
                ?: valObj["intValue"]?.toString()
                ?: valObj["boolValue"]?.toString()
                ?: continue
            out[key] = strVal
        }
        return out
    }
}
