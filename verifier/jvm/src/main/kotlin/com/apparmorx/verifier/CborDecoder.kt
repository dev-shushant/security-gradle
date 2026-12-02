package com.apparmorx.verifier

/**
 * Minimal strict RFC 8949 CBOR decoder for Apple App Attest `attestationObject` and `assertion`
 * payloads with zero external JSON/CBOR runtime dependencies.
 */
internal sealed class CborValue {
    data class Unsigned(val value: Long) : CborValue()
    data class Negative(val value: Long) : CborValue()
    data class Bytes(val value: ByteArray) : CborValue() {
        override fun equals(other: Any?): Boolean = other is Bytes && value.contentEquals(other.value)
        override fun hashCode(): Int = value.contentHashCode()
    }
    data class Text(val value: String) : CborValue()
    data class Array(val items: List<CborValue>) : CborValue()
    data class Map(val entries: kotlin.collections.Map<CborValue, CborValue>) : CborValue()
    data class Bool(val value: Boolean) : CborValue()
    data object Null : CborValue()
}

internal object CborDecoder {
    fun decode(bytes: ByteArray): CborValue {
        val cursor = Cursor(bytes)
        val value = readValue(cursor)
        require(cursor.pos == bytes.size) { "Trailing bytes in CBOR payload" }
        return value
    }

    private class Cursor(val data: ByteArray, var pos: Int = 0) {
        fun readU8(): Int {
            require(pos < data.size) { "Unexpected end of CBOR input" }
            return data[pos++].toInt() and 0xFF
        }

        fun readBytes(n: Int): ByteArray {
            require(n >= 0 && pos + n <= data.size) { "CBOR length out of bounds: $n" }
            val out = data.copyOfRange(pos, pos + n)
            pos += n
            return out
        }

        fun readUInt(additional: Int): Long = when {
            additional < 24 -> additional.toLong()
            additional == 24 -> readU8().toLong()
            additional == 25 -> {
                val b = readBytes(2)
                (((b[0].toLong() and 0xFF) shl 8) or (b[1].toLong() and 0xFF))
            }
            additional == 26 -> {
                val b = readBytes(4)
                (((b[0].toLong() and 0xFF) shl 24) or
                    ((b[1].toLong() and 0xFF) shl 16) or
                    ((b[2].toLong() and 0xFF) shl 8) or
                    (b[3].toLong() and 0xFF))
            }
            additional == 27 -> {
                val b = readBytes(8)
                var v = 0L
                for (i in 0 until 8) {
                    v = (v shl 8) or (b[i].toLong() and 0xFF)
                }
                v
            }
            else -> error("Unsupported CBOR additional info: $additional")
        }
    }

    private fun readValue(cursor: Cursor): CborValue {
        val header = cursor.readU8()
        val major = (header ushr 5) and 0x07
        val additional = header and 0x1F

        return when (major) {
            0 -> CborValue.Unsigned(cursor.readUInt(additional))
            1 -> CborValue.Negative(-1L - cursor.readUInt(additional))
            2 -> {
                val len = cursor.readUInt(additional).toInt()
                CborValue.Bytes(cursor.readBytes(len))
            }
            3 -> {
                val len = cursor.readUInt(additional).toInt()
                CborValue.Text(cursor.readBytes(len).decodeToString())
            }
            4 -> {
                val len = cursor.readUInt(additional).toInt()
                require(len in 0..4096) { "CBOR array size out of range: $len" }
                CborValue.Array(List(len) { readValue(cursor) })
            }
            5 -> {
                val len = cursor.readUInt(additional).toInt()
                require(len in 0..4096) { "CBOR map size out of range: $len" }
                val map = LinkedHashMap<CborValue, CborValue>(len)
                repeat(len) {
                    val key = readValue(cursor)
                    val value = readValue(cursor)
                    map[key] = value
                }
                CborValue.Map(map)
            }
            6 -> {
                cursor.readUInt(additional) // skip semantic tag number
                readValue(cursor)
            }
            7 -> when (additional) {
                20 -> CborValue.Bool(false)
                21 -> CborValue.Bool(true)
                22, 23 -> CborValue.Null
                else -> error("Unsupported CBOR simple value: $additional")
            }
            else -> error("Invalid CBOR major type: $major")
        }
    }
}
