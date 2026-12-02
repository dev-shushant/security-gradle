package com.apparmorx.policy

/**
 * Test-only RFC 8032 Ed25519 signer used solely inside commonTest so multiplatform tests can
 * sign synthetic envelopes without pulling signing code into production commonMain.
 */
internal object TestEd25519Signer {
    private val ORDER_L: LongArray = longArrayOf(
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    )

    private val GF_ZERO: LongArray = LongArray(16)
    private val GF_ONE: LongArray = LongArray(16).apply { this[0] = 1L }
    private val D2: LongArray = longArrayOf(
        0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
        0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406,
    )
    private val BX: LongArray = longArrayOf(
        0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
        0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169,
    )
    private val BY: LongArray = longArrayOf(
        0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    )

    fun sign(seed32: ByteArray, message: ByteArray): ByteArray {
        require(seed32.size == 32)
        val d = CryptoPrimitives.sha512(seed32)
        d[0] = (d[0].toInt() and 248).toByte()
        d[31] = ((d[31].toInt() and 127) or 64).toByte()

        val aPoint = Array(4) { LongArray(16) }
        scalarMultBase(aPoint, d.copyOfRange(0, 32))
        val pk = ByteArray(32)
        pack(pk, aPoint)

        // r = SHA512(d[32..63] || M) mod L
        val rInput = ByteArray(32 + message.size)
        d.copyInto(rInput, destinationOffset = 0, startIndex = 32, endIndex = 64)
        message.copyInto(rInput, destinationOffset = 32)
        val r = reduceModL(CryptoPrimitives.sha512(rInput))

        val rPoint = Array(4) { LongArray(16) }
        scalarMultBase(rPoint, r)
        val rBytes = ByteArray(32)
        pack(rBytes, rPoint)

        // h = SHA512(R || A || M) mod L
        val hInput = ByteArray(64 + message.size)
        rBytes.copyInto(hInput, destinationOffset = 0)
        pk.copyInto(hInput, destinationOffset = 32)
        message.copyInto(hInput, destinationOffset = 64)
        val h = reduceModL(CryptoPrimitives.sha512(hInput))

        // S = (r + h * a) mod L
        val x = LongArray(64)
        for (i in 0 until 32) x[i] = r[i].toLong() and 0xffL
        for (i in 0 until 32) {
            for (j in 0 until 32) {
                x[i + j] += (h[i].toLong() and 0xffL) * (d[j].toLong() and 0xffL)
            }
        }
        val sBytes = modL64(x)
        return rBytes + sBytes
    }

    private fun reduceModL(h64: ByteArray): ByteArray {
        val x = LongArray(64) { i -> h64[i].toLong() and 0xffL }
        return modL64(x)
    }

    private fun modL64(x: LongArray): ByteArray {
        for (i in 63 downTo 32) {
            var carry = 0L
            val end = i - 12
            for (j in (i - 32) until end) {
                x[j] += carry - 16L * x[i] * ORDER_L[j - (i - 32)]
                carry = (x[j] + 128L) shr 8
                x[j] -= carry shl 8
            }
            x[end] += carry
            x[i] = 0L
        }
        var carry = 0L
        for (j in 0 until 32) {
            x[j] += carry - (x[31] shr 4) * ORDER_L[j]
            carry = x[j] shr 8
            x[j] = x[j] and 0xffL
        }
        for (j in 0 until 32) x[j] -= carry * ORDER_L[j]
        val r = ByteArray(32)
        for (i in 0 until 32) {
            x[i + 1] += x[i] shr 8
            r[i] = (x[i] and 0xffL).toByte()
        }
        return r
    }

    private fun scalarMultBase(p: Array<LongArray>, s: ByteArray) {
        val q = Array(4) { LongArray(16) }
        BX.copyInto(q[0])
        BY.copyInto(q[1])
        GF_ONE.copyInto(q[2])
        m(q[3], BX, BY)
        GF_ZERO.copyInto(p[0])
        GF_ONE.copyInto(p[1])
        GF_ONE.copyInto(p[2])
        GF_ZERO.copyInto(p[3])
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
        z(a, p[1], p[0]); z(t, q[1], q[0]); m(a, a, t)
        a(b, p[0], p[1]); a(t, q[0], q[1]); m(b, b, t)
        m(c, p[3], q[3]); m(c, c, D2)
        m(d, p[2], q[2]); a(d, d, d)
        z(e, b, a); z(f, d, c); a(g, d, c); a(h, b, a)
        m(p[0], e, f); m(p[1], h, g); m(p[2], g, f); m(p[3], e, h)
    }

    private fun cswap(p: Array<LongArray>, q: Array<LongArray>, b: Int) {
        for (i in 0 until 4) sel25519(p[i], q[i], b)
    }

    private fun pack(r: ByteArray, p: Array<LongArray>) {
        val tx = LongArray(16); val ty = LongArray(16); val zi = LongArray(16)
        inv25519(zi, p[2]); m(tx, p[0], zi); m(ty, p[1], zi)
        pack25519(r, ty)
        r[31] = (r[31].toInt() xor (par25519(tx) shl 7)).toByte()
    }

    private fun a(o: LongArray, a: LongArray, b: LongArray) { for (i in 0 until 16) o[i] = a[i] + b[i] }
    private fun z(o: LongArray, a: LongArray, b: LongArray) { for (i in 0 until 16) o[i] = a[i] - b[i] }
    private fun s(o: LongArray, a: LongArray) { m(o, a, a) }
    private fun m(o: LongArray, a: LongArray, b: LongArray) {
        val t = LongArray(31)
        for (i in 0 until 16) for (j in 0 until 16) t[i + j] += a[i] * b[j]
        for (i in 0 until 15) t[i] += 38L * t[i + 16]
        for (i in 0 until 16) o[i] = t[i]
        car25519(o); car25519(o)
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
        for (i in 0 until 16) { val t = c and (p[i] xor q[i]); p[i] = p[i] xor t; q[i] = q[i] xor t }
    }
    private fun pack25519(o: ByteArray, n: LongArray) {
        val m = LongArray(16); val t = n.copyOf()
        car25519(t); car25519(t); car25519(t)
        for (j in 0 until 2) {
            m[0] = t[0] - 0xffedL
            for (i in 1 until 15) { m[i] = t[i] - 0xffffL - ((m[i - 1] shr 16) and 1L); m[i - 1] = m[i - 1] and 0xffffL }
            m[15] = t[15] - 0x7fffL - ((m[14] shr 16) and 1L)
            val b = ((m[15] shr 16) and 1L).toInt(); m[14] = m[14] and 0xffffL
            sel25519(t, m, 1 - b)
        }
        for (i in 0 until 16) { o[2 * i] = (t[i] and 0xffL).toByte(); o[2 * i + 1] = ((t[i] shr 8) and 0xffL).toByte() }
    }
    private fun par25519(a: LongArray): Int { val d = ByteArray(32); pack25519(d, a); return d[0].toInt() and 1 }
    private fun inv25519(o: LongArray, i: LongArray) {
        val c = i.copyOf()
        for (a in 253 downTo 0) { s(c, c); if (a != 2 && a != 4) m(c, c, i) }
        c.copyInto(o)
    }
}
