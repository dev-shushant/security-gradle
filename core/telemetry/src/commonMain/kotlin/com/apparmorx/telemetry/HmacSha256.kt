package com.apparmorx.telemetry

import com.apparmorx.policy.CryptoPrimitives

/**
 * Pure-Kotlin RFC 2104 HMAC-SHA256 implementation backed by [CryptoPrimitives.sha256].
 */
public object HmacSha256 {
    private const val BLOCK_SIZE: Int = 64

    public fun mac(key: ByteArray, data: ByteArray): ByteArray {
        val normalizedKey = if (key.size > BLOCK_SIZE) CryptoPrimitives.sha256(key) else key
        val kPad = ByteArray(BLOCK_SIZE)
        normalizedKey.copyInto(kPad)

        val inner = ByteArray(BLOCK_SIZE + data.size)
        val outer = ByteArray(BLOCK_SIZE + 32)
        for (i in 0 until BLOCK_SIZE) {
            val b = kPad[i].toInt() and 0xFF
            inner[i] = (b xor 0x36).toByte()
            outer[i] = (b xor 0x5c).toByte()
        }
        data.copyInto(inner, destinationOffset = BLOCK_SIZE)
        val innerHash = CryptoPrimitives.sha256(inner)
        innerHash.copyInto(outer, destinationOffset = BLOCK_SIZE)
        return CryptoPrimitives.sha256(outer)
    }

    public fun macHex(key: ByteArray, data: ByteArray): String =
        CryptoPrimitives.sha256HexFromDigest(mac(key, data))

    public fun macHex(secret: String, data: String): String =
        macHex(secret.encodeToByteArray(), data.encodeToByteArray())
}

private fun CryptoPrimitives.sha256HexFromDigest(bytes: ByteArray): String =
    buildString(bytes.size * 2) {
        val hex = "0123456789abcdef"
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            append(hex[v ushr 4])
            append(hex[v and 0x0F])
        }
    }
