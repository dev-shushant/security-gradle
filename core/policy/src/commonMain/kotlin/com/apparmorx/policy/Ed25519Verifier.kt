package com.apparmorx.policy

import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * Pure-Kotlin RFC 8032 Ed25519 signature verifier.
 *
 * Works identically on JVM, Android (including API 24-32 where JCA lacks Ed25519), and iOS without
 * native or third-party crypto dependencies. Rejects non-canonical scalars (`S >= L`), non-canonical
 * field coordinates (`y >= p`), and malformed X.509 SPKI envelopes.
 */
@OptIn(ExperimentalEncodingApi::class)
public object Ed25519Verifier {
    // X.509 SubjectPublicKeyInfo prefix for Ed25519 (OID 1.3.101.112):
    // 30 2a (SEQUENCE 42) 30 05 (SEQUENCE 5) 06 03 2b 65 70 (OID) 03 21 00 (BIT STRING 33, 0 unused)
    private val ED25519_SPKI_PREFIX: ByteArray = byteArrayOf(
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    )

    // Group order L in little-endian 256-bit (32 bytes): 2^252 + 27742317777372353535851937790883648493
    private val ORDER_L_BYTES: IntArray = intArrayOf(
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    )

    private val ORDER_L_MOD: LongArray = longArrayOf(
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    )

    private val GF_ZERO: LongArray = LongArray(16)
    private val GF_ONE: LongArray = LongArray(16).apply { this[0] = 1L }

    // Edwards25519 curve constant d = -121665 / 121666 mod p
    private val D: LongArray = longArrayOf(
        0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
        0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203,
    )

    // 2 * d mod p
    private val D2: LongArray = longArrayOf(
        0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
        0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406,
    )

    // sqrt(-1) mod p
    private val I: LongArray = longArrayOf(
        0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
        0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83,
    )

    // Base point B = (X, Y)
    private val BX: LongArray = longArrayOf(
        0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
        0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169,
    )
    private val BY: LongArray = longArrayOf(
        0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    )

    /**
     * Verifies an Ed25519 [signature] over [message] using a Base64-encoded X.509 SPKI public key.
     */
    public fun verifySpkiBase64(spkiBase64: String, message: ByteArray, signature: ByteArray): Boolean {
        val der = try {
            Base64.decode(spkiBase64.trim())
        } catch (_: IllegalArgumentException) {
            return false
        }
        val rawKey = extractRawPublicKeyFromSpki(der) ?: return false
        return verifyRaw(rawKey, message, signature)
    }

    internal fun extractRawPublicKeyFromSpki(der: ByteArray): ByteArray? {
        if (der.size != ED25519_SPKI_PREFIX.size + 32) return null
        for (i in ED25519_SPKI_PREFIX.indices) {
            if (der[i] != ED25519_SPKI_PREFIX[i]) return null
        }
        return der.copyOfRange(ED25519_SPKI_PREFIX.size, der.size)
    }

    /**
     * Verifies an Ed25519 [signature] (64 bytes) over [message] using a raw 32-byte [publicKey].
     */
    public fun verifyRaw(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != 32 || signature.size != 64) return false

        // Reject non-canonical S >= L (RFC 8032 §5.1.7)
        if (!isScalarCanonical(signature, 32)) return false

        val negA = Array(4) { LongArray(16) }
        if (!unpackNeg(negA, publicKey)) return false

        val rPoint = Array(4) { LongArray(16) }
        if (!unpackNeg(rPoint, signature.copyOfRange(0, 32))) return false

        // h = SHA-512(R || A || M) mod L
        val hashInput = ByteArray(64 + message.size)
        signature.copyInto(hashInput, destinationOffset = 0, startIndex = 0, endIndex = 32)
        publicKey.copyInto(hashInput, destinationOffset = 32, startIndex = 0, endIndex = 32)
        message.copyInto(hashInput, destinationOffset = 64)
        val h = CryptoPrimitives.sha512(hashInput)
        val k = reduceModL(h)

        val p = Array(4) { LongArray(16) }
        val q = Array(4) { LongArray(16) }
        val sBytes = signature.copyOfRange(32, 64)

        scalarMult(p, negA, k)
        scalarMultBase(q, sBytes)
        add(p, q)

        val t = ByteArray(32)
        pack(t, p)
        return constantTimeEquals32(signature, t)
    }

    private fun isScalarCanonical(bytes: ByteArray, offset: Int): Boolean {
        for (i in 31 downTo 0) {
            val sByte = bytes[offset + i].toInt() and 0xFF
            val lByte = ORDER_L_BYTES[i]
            if (sByte < lByte) return true
            if (sByte > lByte) return false
        }
        // Equal to L -> non-canonical
        return false
    }

    private fun constantTimeEquals32(a: ByteArray, b: ByteArray): Boolean {
        var diff = 0
        for (i in 0 until 32) {
            diff = diff or ((a[i].toInt() xor b[i].toInt()) and 0xFF)
        }
        return diff == 0
    }

    private fun unpackNeg(r: Array<LongArray>, p: ByteArray): Boolean {
        // Reject non-canonical y >= p (p = 2^255 - 19):
        // y is canonical iff y != p, i.e., if top bits 254..1 == all 1s and low byte >= 0xed
        if (!isCanonicalFieldEncoding(p)) return false

        val t = LongArray(16)
        val chk = LongArray(16)
        val num = LongArray(16)
        val den = LongArray(16)
        val den2 = LongArray(16)
        val den4 = LongArray(16)
        val den6 = LongArray(16)

        set(r[2], GF_ONE)
        unpack25519(r[1], p)
        s(num, r[1])
        m(den, num, D)
        z(num, num, r[2])
        a(den, r[2], den)

        s(den2, den)
        s(den4, den2)
        m(den6, den4, den2)
        m(t, den6, den)
        m(t, t, num)

        pow2523(t, t)
        m(t, t, num)
        m(t, t, den)
        m(t, t, den)
        m(r[0], t, den)

        s(chk, r[0])
        m(chk, chk, den)
        if (neq25519(chk, num) != 0) m(r[0], r[0], I)

        s(chk, r[0])
        m(chk, chk, den)
        if (neq25519(chk, num) != 0) return false

        if (par25519(r[0]) == ((p[31].toInt() ushr 7) and 1)) z(r[0], GF_ZERO, r[0])

        // Reject x == 0 with sign bit == 1 (non-canonical encoding of zero)
        val packedX = ByteArray(32)
        pack25519(packedX, r[0])
        var xIsZero = true
        for (b in packedX) {
            if (b != 0.toByte()) {
                xIsZero = false
                break
            }
        }
        if (xIsZero && ((p[31].toInt() ushr 7) and 1) == 1) return false

        m(r[3], r[0], r[1])
        return true
    }

    private fun isCanonicalFieldEncoding(yBytes: ByteArray): Boolean {
        val last = yBytes[31].toInt() and 0x7F
        if (last != 0x7F) return true
        for (i in 1..30) {
            if ((yBytes[i].toInt() and 0xFF) != 0xFF) return true
        }
        return (yBytes[0].toInt() and 0xFF) < 0xED
    }

    private fun scalarMultBase(p: Array<LongArray>, s: ByteArray) {
        val q = Array(4) { LongArray(16) }
        set(q[0], BX)
        set(q[1], BY)
        set(q[2], GF_ONE)
        m(q[3], BX, BY)
        scalarMult(p, q, s)
    }

    private fun scalarMult(p: Array<LongArray>, q: Array<LongArray>, s: ByteArray) {
        set(p[0], GF_ZERO)
        set(p[1], GF_ONE)
        set(p[2], GF_ONE)
        set(p[3], GF_ZERO)
        for (i in 255 downTo 0) {
            val b = (s[i ushr 3].toInt() ushr (i and 7)) and 1
            cswap(p, q, b)
            add(q, p)
            add(p, p)
            cswap(p, q, b)
        }
    }

    private fun add(p: Array<LongArray>, q: Array<LongArray>) {
        val a = LongArray(16)
        val b = LongArray(16)
        val c = LongArray(16)
        val d = LongArray(16)
        val t = LongArray(16)
        val e = LongArray(16)
        val f = LongArray(16)
        val g = LongArray(16)
        val h = LongArray(16)

        z(a, p[1], p[0])
        z(t, q[1], q[0])
        m(a, a, t)
        a(b, p[0], p[1])
        a(t, q[0], q[1])
        m(b, b, t)
        m(c, p[3], q[3])
        m(c, c, D2)
        m(d, p[2], q[2])
        a(d, d, d)
        z(e, b, a)
        z(f, d, c)
        a(g, d, c)
        a(h, b, a)

        m(p[0], e, f)
        m(p[1], h, g)
        m(p[2], g, f)
        m(p[3], e, h)
    }

    private fun cswap(p: Array<LongArray>, q: Array<LongArray>, b: Int) {
        for (i in 0 until 4) sel25519(p[i], q[i], b)
    }

    private fun pack(r: ByteArray, p: Array<LongArray>) {
        val tx = LongArray(16)
        val ty = LongArray(16)
        val zi = LongArray(16)
        inv25519(zi, p[2])
        m(tx, p[0], zi)
        m(ty, p[1], zi)
        pack25519(r, ty)
        r[31] = (r[31].toInt() xor (par25519(tx) shl 7)).toByte()
    }

    private fun set(r: LongArray, a: LongArray) {
        a.copyInto(r)
    }

    private fun a(o: LongArray, a: LongArray, b: LongArray) {
        for (i in 0 until 16) o[i] = a[i] + b[i]
    }

    private fun z(o: LongArray, a: LongArray, b: LongArray) {
        for (i in 0 until 16) o[i] = a[i] - b[i]
    }

    private fun s(o: LongArray, a: LongArray) {
        m(o, a, a)
    }

    private fun m(o: LongArray, a: LongArray, b: LongArray) {
        val t = LongArray(31)
        for (i in 0 until 16) {
            for (j in 0 until 16) {
                t[i + j] += a[i] * b[j]
            }
        }
        for (i in 0 until 15) t[i] += 38L * t[i + 16]
        for (i in 0 until 16) o[i] = t[i]
        car25519(o)
        car25519(o)
    }

    private fun car25519(o: LongArray) {
        for (i in 0 until 16) {
            o[i] += (1L shl 16)
            val c = o[i] shr 16
            o[(i + 1) * (if (i < 15) 1 else 0)] += c - 1L + 37L * (c - 1L) * (if (i == 15) 1 else 0)
            o[i] -= c shl 16
        }
    }

    private fun sel25519(p: LongArray, q: LongArray, b: Int) {
        val c = (b - 1).inv().toLong()
        for (i in 0 until 16) {
            val t = c and (p[i] xor q[i])
            p[i] = p[i] xor t
            q[i] = q[i] xor t
        }
    }

    private fun pack25519(o: ByteArray, n: LongArray) {
        val m = LongArray(16)
        val t = n.copyOf()
        car25519(t)
        car25519(t)
        car25519(t)
        for (j in 0 until 2) {
            m[0] = t[0] - 0xffedL
            for (i in 1 until 15) {
                m[i] = t[i] - 0xffffL - ((m[i - 1] shr 16) and 1L)
                m[i - 1] = m[i - 1] and 0xffffL
            }
            m[15] = t[15] - 0x7fffL - ((m[14] shr 16) and 1L)
            val b = ((m[15] shr 16) and 1L).toInt()
            m[14] = m[14] and 0xffffL
            sel25519(t, m, 1 - b)
        }
        for (i in 0 until 16) {
            o[2 * i] = (t[i] and 0xffL).toByte()
            o[2 * i + 1] = ((t[i] shr 8) and 0xffL).toByte()
        }
    }

    private fun neq25519(a: LongArray, b: LongArray): Int {
        val c = ByteArray(32)
        val d = ByteArray(32)
        pack25519(c, a)
        pack25519(d, b)
        return if (constantTimeEquals32(c, d)) 0 else 1
    }

    private fun par25519(a: LongArray): Int {
        val d = ByteArray(32)
        pack25519(d, a)
        return d[0].toInt() and 1
    }

    private fun unpack25519(o: LongArray, n: ByteArray) {
        for (i in 0 until 16) {
            o[i] = (n[2 * i].toLong() and 0xffL) + ((n[2 * i + 1].toLong() and 0xffL) shl 8)
        }
        o[15] = o[15] and 0x7fffL
    }

    private fun inv25519(o: LongArray, i: LongArray) {
        val c = i.copyOf()
        for (a in 253 downTo 0) {
            s(c, c)
            if (a != 2 && a != 4) m(c, c, i)
        }
        set(o, c)
    }

    private fun pow2523(o: LongArray, i: LongArray) {
        val c = i.copyOf()
        for (a in 250 downTo 0) {
            s(c, c)
            if (a != 1) m(c, c, i)
        }
        set(o, c)
    }

    private fun reduceModL(xInput: ByteArray): ByteArray {
        val x = LongArray(64) { i -> xInput[i].toLong() and 0xffL }
        for (i in 63 downTo 32) {
            var carry = 0L
            val jRangeEnd = i - 12
            for (j in (i - 32) until jRangeEnd) {
                x[j] += carry - 16L * x[i] * ORDER_L_MOD[j - (i - 32)]
                carry = (x[j] + 128L) shr 8
                x[j] -= carry shl 8
            }
            x[jRangeEnd] += carry
            x[i] = 0L
        }
        var carry = 0L
        for (j in 0 until 32) {
            x[j] += carry - (x[31] shr 4) * ORDER_L_MOD[j]
            carry = x[j] shr 8
            x[j] = x[j] and 0xffL
        }
        for (j in 0 until 32) x[j] -= carry * ORDER_L_MOD[j]
        val r = ByteArray(32)
        for (i in 0 until 32) {
            x[i + 1] += x[i] shr 8
            r[i] = (x[i] and 0xffL).toByte()
        }
        return r
    }
}
