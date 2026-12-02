package com.apparmorx.policy

/**
 * Pure-Kotlin NIST FIPS 180-4 SHA-256 and SHA-512 primitives with zero platform dependencies.
 */
public object CryptoPrimitives {
    private const val HEX_CHARS: String = "0123456789abcdef"

    private val SHA256_K: IntArray = intArrayOf(
        0x428a2f98, 0x71374491, 0xb5c0fbcfU.toInt(), 0xe9b5dba5U.toInt(),
        0x3956c25b, 0x59f111f1, 0x923f82a4U.toInt(), 0xab1c5ed5U.toInt(),
        0xd807aa98U.toInt(), 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1feU.toInt(), 0x9bdc06a7U.toInt(), 0xc19bf174U.toInt(),
        0xe49b69c1U.toInt(), 0xefbe4786U.toInt(), 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152U.toInt(), 0xa831c66dU.toInt(), 0xb00327c8U.toInt(), 0xbf597fc7U.toInt(),
        0xc6e00bf3U.toInt(), 0xd5a79147U.toInt(), 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92eU.toInt(), 0x92722c85U.toInt(),
        0xa2bfe8a1U.toInt(), 0xa81a664bU.toInt(), 0xc24b8b70U.toInt(), 0xc76c51a3U.toInt(),
        0xd192e819U.toInt(), 0xd6990624U.toInt(), 0xf40e3585U.toInt(), 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814U.toInt(), 0x8cc70208U.toInt(),
        0x90befffaU.toInt(), 0xa4506cebU.toInt(), 0xbef9a3f7U.toInt(), 0xc67178f2U.toInt(),
    )

    private val SHA512_K: LongArray = longArrayOf(
        0x428a2f98d728ae22L, 0x7137449123ef65cdL, 0xb5c0fbcfec4d3b2fUL.toLong(), 0xe9b5dba58189dbbcUL.toLong(),
        0x3956c25bf348b538L, 0x59f111f1b605d019L, 0x923f82a4af194f9bUL.toLong(), 0xab1c5ed5da6d8118UL.toLong(),
        0xd807aa98a3030242UL.toLong(), 0x12835b0145706fbeL, 0x243185be4ee4b28cL, 0x550c7dc3d5ffb4e2L,
        0x72be5d74f27b896fL, 0x80deb1fe3b1696b1UL.toLong(), 0x9bdc06a725c71235UL.toLong(), 0xc19bf174cf692694UL.toLong(),
        0xe49b69c19ef14ad2UL.toLong(), 0xefbe4786384f25e3UL.toLong(), 0x0fc19dc68b8cd5b5L, 0x240ca1cc77ac9c65L,
        0x2de92c6f592b0275L, 0x4a7484aa6ea6e483L, 0x5cb0a9dcbd41fbd4L, 0x76f988da831153b5L,
        0x983e5152ee66dfabUL.toLong(), 0xa831c66d2db43210UL.toLong(), 0xb00327c898fb213fUL.toLong(), 0xbf597fc7beef0ee4UL.toLong(),
        0xc6e00bf33da88fc2UL.toLong(), 0xd5a79147930aa725UL.toLong(), 0x06ca6351e003826fL, 0x142929670a0e6e70L,
        0x27b70a8546d22ffcL, 0x2e1b21385c26c926L, 0x4d2c6dfc5ac42aedL, 0x53380d139d95b3dfL,
        0x650a73548baf63deL, 0x766a0abb3c77b2a8L, 0x81c2c92e47edaee6UL.toLong(), 0x92722c851482353bUL.toLong(),
        0xa2bfe8a14cf10364UL.toLong(), 0xa81a664bbc423001UL.toLong(), 0xc24b8b70d0f89791UL.toLong(), 0xc76c51a30654be30UL.toLong(),
        0xd192e819d6ef5218UL.toLong(), 0xd69906245565a910UL.toLong(), 0xf40e35855771202aUL.toLong(), 0x106aa07032bbd1b8L,
        0x19a4c116b8d2d0c8L, 0x1e376c085141ab53L, 0x2748774cdf8eeb99L, 0x34b0bcb5e19b48a8L,
        0x391c0cb3c5c95a63L, 0x4ed8aa4ae3418acbL, 0x5b9cca4f7763e373L, 0x682e6ff3d6b2b8a3L,
        0x748f82ee5defb2fcL, 0x78a5636f43172f60L, 0x84c87814a1f0ab72UL.toLong(), 0x8cc702081a6439ecUL.toLong(),
        0x90befffa23631e28UL.toLong(), 0xa4506cebde82bde9UL.toLong(), 0xbef9a3f7b2c67915UL.toLong(), 0xc67178f2e372532bUL.toLong(),
        0xca273eceea26619cUL.toLong(), 0xd186b8c721c0c207UL.toLong(), 0xeada7dd6cde0eb1eUL.toLong(), 0xf57d4f7fee6ed178UL.toLong(),
        0x06f067aa72176fbaL, 0x0a637dc5a2c898a6L, 0x113f9804bef90daeL, 0x1b710b35131c471bL,
        0x28db77f523047d84L, 0x32caab7b40c72493L, 0x3c9ebe0a15c9bebcL, 0x431d67c49c100d4cL,
        0x4cc5d4becb3e42b6L, 0x597f299cfc657e2aL, 0x5fcb6fab3ad6faecL, 0x6c44198c4a475817L,
    )

    public fun sha256(input: ByteArray): ByteArray {
        val h = intArrayOf(
            0x6a09e667, 0xbb67ae85U.toInt(), 0x3c6ef372, 0xa54ff53aU.toInt(),
            0x510e527f, 0x9b05688cU.toInt(), 0x1f83d9ab, 0x5be0cd19,
        )
        val padded = padSha256(input)
        val w = IntArray(64)
        var offset = 0
        while (offset < padded.size) {
            for (i in 0 until 16) {
                val j = offset + i * 4
                w[i] = ((padded[j].toInt() and 0xFF) shl 24) or
                    ((padded[j + 1].toInt() and 0xFF) shl 16) or
                    ((padded[j + 2].toInt() and 0xFF) shl 8) or
                    (padded[j + 3].toInt() and 0xFF)
            }
            for (i in 16 until 64) {
                val s0 = w[i - 15].rotateRight(7) xor w[i - 15].rotateRight(18) xor (w[i - 15] ushr 3)
                val s1 = w[i - 2].rotateRight(17) xor w[i - 2].rotateRight(19) xor (w[i - 2] ushr 10)
                w[i] = w[i - 16] + s0 + w[i - 7] + s1
            }
            var a = h[0]
            var b = h[1]
            var c = h[2]
            var d = h[3]
            var e = h[4]
            var f = h[5]
            var g = h[6]
            var hh = h[7]
            for (i in 0 until 64) {
                val s1 = e.rotateRight(6) xor e.rotateRight(11) xor e.rotateRight(25)
                val ch = (e and f) xor (e.inv() and g)
                val temp1 = hh + s1 + ch + SHA256_K[i] + w[i]
                val s0 = a.rotateRight(2) xor a.rotateRight(13) xor a.rotateRight(22)
                val maj = (a and b) xor (a and c) xor (b and c)
                val temp2 = s0 + maj
                hh = g
                g = f
                f = e
                e = d + temp1
                d = c
                c = b
                b = a
                a = temp1 + temp2
            }
            h[0] += a
            h[1] += b
            h[2] += c
            h[3] += d
            h[4] += e
            h[5] += f
            h[6] += g
            h[7] += hh
            offset += 64
        }
        val out = ByteArray(32)
        for (i in 0 until 8) {
            val v = h[i]
            out[i * 4] = (v ushr 24).toByte()
            out[i * 4 + 1] = (v ushr 16).toByte()
            out[i * 4 + 2] = (v ushr 8).toByte()
            out[i * 4 + 3] = v.toByte()
        }
        return out
    }

    public fun sha256Hex(input: ByteArray): String = sha256(input).toHexLower()

    public fun sha512(input: ByteArray): ByteArray {
        val h = longArrayOf(
            0x6a09e667f3bcc908L, 0xbb67ae8584caa73bUL.toLong(),
            0x3c6ef372fe94f82bL, 0xa54ff53a5f1d36f1UL.toLong(),
            0x510e527fade682d1L, 0x9b05688c2b3e6c1fUL.toLong(),
            0x1f83d9abfb41bd6bL, 0x5be0cd19137e2179L,
        )
        val padded = padSha512(input)
        val w = LongArray(80)
        var offset = 0
        while (offset < padded.size) {
            for (i in 0 until 16) {
                val j = offset + i * 8
                w[i] = ((padded[j].toLong() and 0xFFL) shl 56) or
                    ((padded[j + 1].toLong() and 0xFFL) shl 48) or
                    ((padded[j + 2].toLong() and 0xFFL) shl 40) or
                    ((padded[j + 3].toLong() and 0xFFL) shl 32) or
                    ((padded[j + 4].toLong() and 0xFFL) shl 24) or
                    ((padded[j + 5].toLong() and 0xFFL) shl 16) or
                    ((padded[j + 6].toLong() and 0xFFL) shl 8) or
                    (padded[j + 7].toLong() and 0xFFL)
            }
            for (i in 16 until 80) {
                val s0 = w[i - 15].rotateRight(1) xor w[i - 15].rotateRight(8) xor (w[i - 15] ushr 7)
                val s1 = w[i - 2].rotateRight(19) xor w[i - 2].rotateRight(61) xor (w[i - 2] ushr 6)
                w[i] = w[i - 16] + s0 + w[i - 7] + s1
            }
            var a = h[0]
            var b = h[1]
            var c = h[2]
            var d = h[3]
            var e = h[4]
            var f = h[5]
            var g = h[6]
            var hh = h[7]
            for (i in 0 until 80) {
                val s1 = e.rotateRight(14) xor e.rotateRight(18) xor e.rotateRight(41)
                val ch = (e and f) xor (e.inv() and g)
                val temp1 = hh + s1 + ch + SHA512_K[i] + w[i]
                val s0 = a.rotateRight(28) xor a.rotateRight(34) xor a.rotateRight(39)
                val maj = (a and b) xor (a and c) xor (b and c)
                val temp2 = s0 + maj
                hh = g
                g = f
                f = e
                e = d + temp1
                d = c
                c = b
                b = a
                a = temp1 + temp2
            }
            h[0] += a
            h[1] += b
            h[2] += c
            h[3] += d
            h[4] += e
            h[5] += f
            h[6] += g
            h[7] += hh
            offset += 128
        }
        val out = ByteArray(64)
        for (i in 0 until 8) {
            val v = h[i]
            out[i * 8] = (v ushr 56).toByte()
            out[i * 8 + 1] = (v ushr 48).toByte()
            out[i * 8 + 2] = (v ushr 40).toByte()
            out[i * 8 + 3] = (v ushr 32).toByte()
            out[i * 8 + 4] = (v ushr 24).toByte()
            out[i * 8 + 5] = (v ushr 16).toByte()
            out[i * 8 + 6] = (v ushr 8).toByte()
            out[i * 8 + 7] = v.toByte()
        }
        return out
    }

    internal fun ByteArray.toHexLower(): String = buildString(size * 2) {
        for (b in this@toHexLower) {
            val v = b.toInt() and 0xFF
            append(HEX_CHARS[v ushr 4])
            append(HEX_CHARS[v and 0x0F])
        }
    }

    private fun padSha256(input: ByteArray): ByteArray {
        val bitLen = input.size.toLong() * 8L
        val totalLen = ((input.size + 9 + 63) / 64) * 64
        val out = ByteArray(totalLen)
        input.copyInto(out)
        out[input.size] = 0x80.toByte()
        for (i in 0 until 8) {
            out[totalLen - 1 - i] = ((bitLen ushr (i * 8)) and 0xFFL).toByte()
        }
        return out
    }

    private fun padSha512(input: ByteArray): ByteArray {
        val bitLen = input.size.toLong() * 8L
        val totalLen = ((input.size + 17 + 127) / 128) * 128
        val out = ByteArray(totalLen)
        input.copyInto(out)
        out[input.size] = 0x80.toByte()
        for (i in 0 until 8) {
            out[totalLen - 1 - i] = ((bitLen ushr (i * 8)) and 0xFFL).toByte()
        }
        return out
    }
}
