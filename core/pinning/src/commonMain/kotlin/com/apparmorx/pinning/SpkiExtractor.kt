package com.apparmorx.pinning

import com.apparmorx.policy.CryptoPrimitives
import kotlin.io.encoding.Base64

/**
 * Pure-Kotlin ASN.1 DER parser that extracts the exact `SubjectPublicKeyInfo` TLV bytes from an
 * X.509 certificate and computes its Base64-encoded SHA-256 pin.
 *
 * Works identically across JVM, Android, iOS (`SecCertificateCopyData`), and Dart/BoringSSL.
 */
public object SpkiExtractor {
    private const val TAG_SEQUENCE: Int = 0x30
    private const val TAG_INTEGER: Int = 0x02
    private const val TAG_EXPLICIT_VERSION: Int = 0xA0

    public fun spkiSha256Base64(certificateDer: ByteArray): String? {
        val spki = extractSpkiDer(certificateDer) ?: return null
        return Base64.encode(CryptoPrimitives.sha256(spki))
    }

    public fun extractSpkiDer(certificateDer: ByteArray): ByteArray? {
        val certTlv = readTlv(certificateDer, 0, certificateDer.size) ?: return null
        if (certTlv.tag != TAG_SEQUENCE || certTlv.end != certificateDer.size) return null

        // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
        val tbsTlv = readTlv(certificateDer, certTlv.contentStart, certTlv.end) ?: return null
        if (tbsTlv.tag != TAG_SEQUENCE) return null

        var pos = tbsTlv.contentStart
        val tbsEnd = tbsTlv.end

        // 1. Optional [0] EXPLICIT version
        val first = readTlv(certificateDer, pos, tbsEnd) ?: return null
        if (first.tag == TAG_EXPLICIT_VERSION) {
            pos = first.end
        }

        // 2. serialNumber INTEGER
        val serial = readTlv(certificateDer, pos, tbsEnd) ?: return null
        if (serial.tag != TAG_INTEGER) return null
        pos = serial.end

        // 3. signature AlgorithmIdentifier SEQUENCE
        val sigAlg = readTlv(certificateDer, pos, tbsEnd) ?: return null
        if (sigAlg.tag != TAG_SEQUENCE) return null
        pos = sigAlg.end

        // 4. issuer Name SEQUENCE
        val issuer = readTlv(certificateDer, pos, tbsEnd) ?: return null
        if (issuer.tag != TAG_SEQUENCE) return null
        pos = issuer.end

        // 5. validity Validity SEQUENCE
        val validity = readTlv(certificateDer, pos, tbsEnd) ?: return null
        if (validity.tag != TAG_SEQUENCE) return null
        pos = validity.end

        // 6. subject Name SEQUENCE
        val subject = readTlv(certificateDer, pos, tbsEnd) ?: return null
        if (subject.tag != TAG_SEQUENCE) return null
        pos = subject.end

        // 7. subjectPublicKeyInfo SubjectPublicKeyInfo SEQUENCE
        val spki = readTlv(certificateDer, pos, tbsEnd) ?: return null
        if (spki.tag != TAG_SEQUENCE) return null

        return certificateDer.copyOfRange(spki.start, spki.end)
    }

    private data class DerTlv(
        val tag: Int,
        val start: Int,
        val contentStart: Int,
        val end: Int,
    )

    private fun readTlv(data: ByteArray, offset: Int, limit: Int): DerTlv? {
        if (offset < 0 || offset + 2 > limit || limit > data.size) return null
        val tag = data[offset].toInt() and 0xFF
        // Single-byte universal/context tag check (X.509 TBS uses short tags)
        if ((tag and 0x1F) == 0x1F) return null

        val lenByte = data[offset + 1].toInt() and 0xFF
        val contentStart: Int
        val length: Int
        if (lenByte < 0x80) {
            length = lenByte
            contentStart = offset + 2
        } else {
            val numOctets = lenByte and 0x7F
            if (numOctets == 0 || numOctets > 4 || offset + 2 + numOctets > limit) return null
            var acc = 0L
            for (i in 0 until numOctets) {
                acc = (acc shl 8) or (data[offset + 2 + i].toLong() and 0xFFL)
            }
            if (acc < 0x80L || acc > (limit - (offset + 2 + numOctets)).toLong()) return null
            length = acc.toInt()
            contentStart = offset + 2 + numOctets
        }
        val end = contentStart + length
        if (end > limit || end < contentStart) return null
        return DerTlv(tag = tag, start = offset, contentStart = contentStart, end = end)
    }
}
