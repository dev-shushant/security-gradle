package com.apparmorx.telemetry

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertEquals

class HmacJcaCrossCompatTest {
    @Test
    fun pureKotlinHmacSha256MatchesJcaAcrossShortAndLongKeys() {
        val keys = listOf(
            "short".encodeToByteArray(),
            ByteArray(64) { it.toByte() },
            ByteArray(100) { (it * 7).toByte() }, // > blockSize (64), exercises key hashing
        )
        val messages = listOf(
            ByteArray(0),
            "1700000000.{\"schemaVersion\":2}".encodeToByteArray(),
            ByteArray(256) { (it xor 0x5A).toByte() },
        )

        for (key in keys) {
            val jcaMac = Mac.getInstance("HmacSHA256").apply {
                init(SecretKeySpec(key, "HmacSHA256"))
            }
            for (msg in messages) {
                val expected = jcaMac.doFinal(msg).joinToString("") { "%02x".format(it) }
                assertEquals(expected, HmacSha256.macHex(key, msg))
            }
        }
    }
}
