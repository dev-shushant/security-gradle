package com.apparmorx.verifier

import java.math.BigInteger

internal data class DerElement(
    val tagClass: Int,
    val isConstructed: Boolean,
    val tagNumber: Int,
    val content: ByteArray,
    val children: List<DerElement>,
) {
    fun asUnsignedInt(): Int {
        require(content.isNotEmpty() && content.size <= 4) { "Invalid DER integer length: ${content.size}" }
        return BigInteger(content).toInt()
    }

    fun asBoolean(): Boolean {
        require(content.size == 1) { "Invalid DER boolean length: ${content.size}" }
        return content[0].toInt() != 0
    }
}

internal object Asn1DerParser {
    const val TAG_BOOLEAN = 0x01
    const val TAG_INTEGER = 0x02
    const val TAG_OCTET_STRING = 0x04
    const val TAG_ENUMERATED = 0x0A
    const val TAG_SEQUENCE = 0x10

    const val CLASS_UNIVERSAL = 0
    const val CLASS_CONTEXT_SPECIFIC = 2

    fun parseSingle(bytes: ByteArray): DerElement {
        val (element, next) = readElement(bytes, 0, bytes.size)
        require(next == bytes.size) { "Trailing bytes after DER element" }
        return element
    }

    /**
     * Unwraps an X.509 extension's DER OCTET STRING wrapper when present and parses the inner element.
     */
    fun parseExtensionValue(extensionValueBytes: ByteArray): DerElement {
        val outer = parseSingle(extensionValueBytes)
        return if (outer.tagClass == CLASS_UNIVERSAL && outer.tagNumber == TAG_OCTET_STRING) {
            parseSingle(outer.content)
        } else {
            outer
        }
    }

    private fun readElement(buf: ByteArray, offset: Int, limit: Int): Pair<DerElement, Int> {
        require(offset < limit) { "Unexpected end of DER input" }
        val first = buf[offset].toInt() and 0xFF
        val tagClass = (first ushr 6) and 0x03
        val constructed = (first and 0x20) != 0
        var pos = offset + 1

        var tagNumber = first and 0x1F
        if (tagNumber == 0x1F) {
            tagNumber = 0
            var count = 0
            while (true) {
                require(pos < limit && count < 4) { "Invalid high-tag-number DER header" }
                val b = buf[pos++].toInt() and 0xFF
                tagNumber = (tagNumber shl 7) or (b and 0x7F)
                count++
                if ((b and 0x80) == 0) break
            }
        }

        require(pos < limit) { "Missing DER length" }
        val lenByte = buf[pos++].toInt() and 0xFF
        val length = if ((lenByte and 0x80) == 0) {
            lenByte
        } else {
            val numOctets = lenByte and 0x7F
            require(numOctets in 1..4 && pos + numOctets <= limit) { "Invalid DER multi-byte length" }
            var len = 0
            for (i in 0 until numOctets) {
                len = (len shl 8) or (buf[pos++].toInt() and 0xFF)
            }
            require(len >= 0) { "Negative DER length" }
            len
        }

        require(pos + length <= limit) { "DER element exceeds parent bounds" }
        val content = buf.copyOfRange(pos, pos + length)
        val children = if (constructed) {
            val list = mutableListOf<DerElement>()
            var childPos = pos
            val childEnd = pos + length
            while (childPos < childEnd) {
                val (child, nextPos) = readElement(buf, childPos, childEnd)
                list += child
                childPos = nextPos
            }
            list
        } else {
            emptyList()
        }
        return DerElement(tagClass, constructed, tagNumber, content, children) to (pos + length)
    }
}
