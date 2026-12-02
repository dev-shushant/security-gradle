package com.apparmorx.verifier

import com.apparmorx.attest.CanonicalRequestBinding
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

public data class PlayIntegrityVerdict(
    val requestPackageName: String,
    val requestHash: String,
    val timestampMillis: Long,
    val appRecognitionVerdict: String,
    val deviceRecognitionVerdicts: Set<String>,
    val certificateSha256Digests: Set<String> = emptySet(),
)

public fun interface PlayIntegrityTokenDecoder {
    public suspend fun decode(integrityToken: String): Result<PlayIntegrityVerdict>
}

public sealed class PlayIntegrityOutcome {
    public data class Verified(val verdict: PlayIntegrityVerdict) : PlayIntegrityOutcome()
    public data class Rejected(val reason: String) : PlayIntegrityOutcome()
}

/**
 * Verifies Google Play Integrity verdicts (via local JWE+JWS decryption or an injected Google API
 * adapter) against AppArmorX's [CanonicalRequestBinding.requestHashBase64Url], expected package,
 * cert digest, and required recognition verdicts.
 */
public class PlayIntegrityVerifier(
    private val expectedPackageName: String,
    private val expectedCertSha256Digests: Set<String> = emptySet(),
    private val requiredAppVerdicts: Set<String> = setOf("PLAY_RECOGNIZED"),
    private val acceptedDeviceVerdicts: Set<String> = setOf("MEETS_DEVICE_INTEGRITY", "MEETS_STRONG_INTEGRITY"),
    private val decoder: PlayIntegrityTokenDecoder,
) {
    public suspend fun verify(
        integrityToken: String,
        binding: CanonicalRequestBinding,
    ): PlayIntegrityOutcome {
        if (integrityToken.isBlank()) {
            return PlayIntegrityOutcome.Rejected("empty-integrity-token")
        }
        val verdict = decoder.decode(integrityToken).getOrElse { err ->
            return PlayIntegrityOutcome.Rejected("play-integrity-decode-failed: ${err.message}")
        }
        if (verdict.requestPackageName != expectedPackageName) {
            return PlayIntegrityOutcome.Rejected("package-name-mismatch:${verdict.requestPackageName}")
        }
        if (!MessageDigest.isEqual(
                verdict.requestHash.encodeToByteArray(),
                binding.requestHashBase64Url.encodeToByteArray(),
            )
        ) {
            return PlayIntegrityOutcome.Rejected("request-hash-mismatch")
        }
        if (verdict.appRecognitionVerdict !in requiredAppVerdicts) {
            return PlayIntegrityOutcome.Rejected("app-verdict-rejected:${verdict.appRecognitionVerdict}")
        }
        if (verdict.deviceRecognitionVerdicts.none { it in acceptedDeviceVerdicts }) {
            return PlayIntegrityOutcome.Rejected("device-verdict-rejected:${verdict.deviceRecognitionVerdicts}")
        }
        if (expectedCertSha256Digests.isNotEmpty() &&
            verdict.certificateSha256Digests.none { it in expectedCertSha256Digests }
        ) {
            return PlayIntegrityOutcome.Rejected("signing-certificate-digest-mismatch")
        }
        return PlayIntegrityOutcome.Verified(verdict)
    }

    public companion object {
        /**
         * Helper for local Play Integrity JWE (`dir` + `A256GCM`) + JWS (`ES256`) cryptographic
         * unwrap when using Play Console downloaded decryption/verification keys (zero Google API latency).
         */
        public fun decryptLocalJweAndVerifyJws(
            jweToken: String,
            decryptionKey: SecretKey,
            verificationKey: PublicKey,
        ): String {
            val parts = jweToken.split('.')
            require(parts.size == 5) { "Expected 5-part compact JWE token" }
            val urlDecoder = Base64.getUrlDecoder()
            val protectedHeaderBytes = parts[0].encodeToByteArray()
            val iv = urlDecoder.decode(parts[2])
            val cipherText = urlDecoder.decode(parts[3])
            val authTag = urlDecoder.decode(parts[4])

            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, decryptionKey, GCMParameterSpec(128, iv))
            cipher.updateAAD(protectedHeaderBytes)
            val combined = cipherText + authTag
            val jwsCompact = cipher.doFinal(combined).decodeToString()

            val jwsParts = jwsCompact.split('.')
            require(jwsParts.size == 3) { "Expected 3-part nested JWS token" }
            val signingInput = "${jwsParts[0]}.${jwsParts[1]}".encodeToByteArray()
            val rawSig = urlDecoder.decode(jwsParts[2])
            val derSig = if (rawSig.size == 64) p1363ToDer(rawSig) else rawSig

            val verified = Signature.getInstance("SHA256withECDSA").run {
                initVerify(verificationKey)
                update(signingInput)
                verify(derSig)
            }
            require(verified) { "Play Integrity nested JWS ES256 signature invalid" }
            return urlDecoder.decode(jwsParts[1]).decodeToString()
        }

        private fun p1363ToDer(rAndS: ByteArray): ByteArray {
            val r = rAndS.copyOfRange(0, 32).toPositiveDerInt()
            val s = rAndS.copyOfRange(32, 64).toPositiveDerInt()
            val totalLen = 2 + r.size + 2 + s.size
            val out = ByteArray(2 + totalLen)
            var i = 0
            out[i++] = 0x30
            out[i++] = totalLen.toByte()
            out[i++] = 0x02
            out[i++] = r.size.toByte()
            r.copyInto(out, i)
            i += r.size
            out[i++] = 0x02
            out[i++] = s.size.toByte()
            s.copyInto(out, i)
            return out
        }

        private fun ByteArray.toPositiveDerInt(): ByteArray {
            var start = 0
            while (start < size - 1 && this[start].toInt() == 0) start++
            val slice = copyOfRange(start, size)
            return if ((slice[0].toInt() and 0x80) != 0) byteArrayOf(0x00) + slice else slice
        }
    }
}
