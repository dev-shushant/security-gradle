package com.apparmorx.pinning

import com.apparmorx.policy.CryptoPrimitives
import com.apparmorx.policy.PinManifest
import com.apparmorx.policy.PinRule
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

@OptIn(ExperimentalEncodingApi::class)
class IosPinningTest {
    @Test
    fun extractsSpkiFromDerAndEvaluatesPinOnIosSimulator() {
        // Minimal X.509 Certificate structure with TBS -> SPKI as 7th child (after optional [0] version tag):
        // Child 0: [0] EXPLICIT version (A0 03 02 01 02)
        // Child 1: serial (02 01 01)
        // Child 2: sigAlg (30 00)
        // Child 3: issuer (30 00)
        // Child 4: validity (30 00)
        // Child 5: subject (30 00)
        // Child 6: SPKI (30 06 30 02 06 00 03 00)
        val spki = byteArrayOf(0x30, 0x06, 0x30, 0x02, 0x06, 0x00, 0x03, 0x00)
        val tbsBody = byteArrayOf(
            0xA0.toByte(), 0x03, 0x02, 0x01, 0x02,
            0x02, 0x01, 0x01,
            0x30, 0x00,
            0x30, 0x00,
            0x30, 0x00,
            0x30, 0x00,
        ) + spki
        val tbsCert = byteArrayOf(0x30, tbsBody.size.toByte()) + tbsBody
        val certBody = tbsCert + byteArrayOf(0x30, 0x00, 0x03, 0x01, 0x00)
        val cert = byteArrayOf(0x30, certBody.size.toByte()) + certBody

        val extracted = SpkiExtractor.extractSpkiDer(cert)
        assertEquals(spki.toList(), extracted?.toList())

        val pin = SpkiExtractor.spkiSha256Base64(cert)!!
        val expectedPin = Base64.encode(CryptoPrimitives.sha256(spki))
        assertEquals(expectedPin, pin)

        val backup = Base64.encode(CryptoPrimitives.sha256("backup".encodeToByteArray()))
        val manifest = PinManifest(
            sequence = 1L,
            issuedAtEpochSec = 1_000L,
            expiresAtEpochSec = 2_000L,
            rules = listOf(PinRule("api.apparmorx.dev", listOf(pin, backup), includeSubdomains = true)),
        )
        assertIs<PinEvaluationResult.Matched>(
            PinEvaluator.evaluate("v1.api.apparmorx.dev", listOf(pin), manifest, 1_500L, PinFailureMode.FAIL_CLOSED),
        )
    }
}
