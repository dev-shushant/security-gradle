package com.apparmorx.verifier

import com.apparmorx.attest.CanonicalRequestBinding
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.Date

public enum class AndroidAttestationSecurityLevel(public val code: Int) {
    SOFTWARE(0),
    TRUSTED_ENVIRONMENT(1),
    STRONGBOX(2),
    UNKNOWN(-1),
    ;

    public companion object {
        public fun fromCode(code: Int): AndroidAttestationSecurityLevel =
            entries.firstOrNull { it.code == code } ?: UNKNOWN
    }
}

public enum class VerifiedBootState(public val code: Int) {
    VERIFIED(0),
    SELF_SIGNED(1),
    UNVERIFIED(2),
    FAILED(3),
    UNKNOWN(-1),
    ;

    public companion object {
        public fun fromCode(code: Int): VerifiedBootState =
            entries.firstOrNull { it.code == code } ?: UNKNOWN
    }
}

public data class ParsedKeyAttestation(
    val attestationVersion: Int,
    val attestationSecurityLevel: AndroidAttestationSecurityLevel,
    val keymasterSecurityLevel: AndroidAttestationSecurityLevel,
    val challenge: ByteArray,
    val verifiedBootState: VerifiedBootState?,
    val deviceLocked: Boolean?,
    val rootSha256Hex: String,
    val leafSerial: BigInteger,
)

public sealed class AndroidKeyAttestationOutcome {
    public data class Verified(val attestation: ParsedKeyAttestation) : AndroidKeyAttestationOutcome()
    public data class Rejected(val reason: String) : AndroidKeyAttestationOutcome()
}

/**
 * Verifies Android Keystore Hardware Key Attestation chains + OID `1.3.6.1.4.1.11129.2.1.17`
 * (`KeyDescription` + `RootOfTrust`) + per-request ECDSA signature over [CanonicalRequestBinding].
 */
public class AndroidKeyAttestationVerifier(
    /**
     * SHA-256 hex fingerprints of trusted X.509 root CA certificates (uppercase or lowercase).
     * Defaults to empty set when caller enables [requireTrustedRoot] after loading Google's
     * published Hardware Attestation Root CA certs, or supplies pinned test/enterprise roots.
     */
    private val trustedRootCertSha256Hex: Set<String> = emptySet(),
    private val requireTrustedRoot: Boolean = trustedRootCertSha256Hex.isNotEmpty(),
    private val revokedSerialNumbers: Set<BigInteger> = emptySet(),
    private val requireHardwareSecurityLevel: Boolean = true,
    private val requireVerifiedBoot: Boolean = true,
    private val requireLockedBootloader: Boolean = true,
    private val nowMillis: () -> Long = { System.currentTimeMillis() },
) {
    public fun verifyEnvelope(
        envelope: String,
        binding: CanonicalRequestBinding,
    ): AndroidKeyAttestationOutcome {
        val parts = envelope.split('~')
        if (parts.size != 2 || parts[0].isBlank() || parts[1].isBlank()) {
            return AndroidKeyAttestationOutcome.Rejected("malformed-key-attest-envelope")
        }

        val urlDecoder = Base64.getUrlDecoder()
        val certs = try {
            val cf = CertificateFactory.getInstance("X.509")
            parts[0].split('.').map { encoded ->
                val der = urlDecoder.decode(encoded)
                cf.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
            }
        } catch (t: Throwable) {
            return AndroidKeyAttestationOutcome.Rejected("invalid-x509-chain: ${t.message}")
        }
        if (certs.isEmpty()) {
            return AndroidKeyAttestationOutcome.Rejected("empty-x509-chain")
        }

        val signatureBytes = try {
            urlDecoder.decode(parts[1])
        } catch (t: Throwable) {
            return AndroidKeyAttestationOutcome.Rejected("invalid-signature-encoding")
        }

        val nowDate = Date(nowMillis())
        for (cert in certs) {
            try {
                cert.checkValidity(nowDate)
            } catch (_: Throwable) {
                return AndroidKeyAttestationOutcome.Rejected("expired-or-not-yet-valid-certificate")
            }
            if (cert.serialNumber in revokedSerialNumbers) {
                return AndroidKeyAttestationOutcome.Rejected("revoked-certificate-serial")
            }
        }

        for (i in 0 until certs.size - 1) {
            try {
                certs[i].verify(certs[i + 1].publicKey)
            } catch (_: Throwable) {
                return AndroidKeyAttestationOutcome.Rejected("chain-signature-invalid-at-index-$i")
            }
        }

        val rootCert = certs.last()
        try {
            rootCert.verify(rootCert.publicKey)
        } catch (_: Throwable) {
            return AndroidKeyAttestationOutcome.Rejected("root-self-signature-invalid")
        }

        val rootFingerprint = sha256Hex(rootCert.encoded)
        if (requireTrustedRoot) {
            val normalizedTrusted = trustedRootCertSha256Hex.map { it.lowercase() }.toSet()
            if (rootFingerprint !in normalizedTrusted) {
                return AndroidKeyAttestationOutcome.Rejected("untrusted-attestation-root")
            }
        }

        val leaf = certs.first()
        val sigOk = try {
            Signature.getInstance("SHA256withECDSA").run {
                initVerify(leaf.publicKey)
                update(binding.canonicalString.encodeToByteArray())
                verify(signatureBytes)
            }
        } catch (_: Throwable) {
            false
        }
        if (!sigOk) {
            return AndroidKeyAttestationOutcome.Rejected("request-ecdsa-signature-invalid")
        }

        val extBytes = leaf.getExtensionValue(OID_ANDROID_KEY_ATTESTATION)
            ?: return AndroidKeyAttestationOutcome.Rejected("missing-android-key-attestation-extension")

        val parsed = try {
            parseKeyDescription(extBytes, rootFingerprint, leaf.serialNumber)
        } catch (t: Throwable) {
            return AndroidKeyAttestationOutcome.Rejected("invalid-key-description-asn1: ${t.message}")
        }

        if (!MessageDigest.isEqual(parsed.challenge, binding.clientDataHash)) {
            return AndroidKeyAttestationOutcome.Rejected("attestation-challenge-mismatch")
        }

        if (requireHardwareSecurityLevel &&
            parsed.attestationSecurityLevel != AndroidAttestationSecurityLevel.TRUSTED_ENVIRONMENT &&
            parsed.attestationSecurityLevel != AndroidAttestationSecurityLevel.STRONGBOX
        ) {
            return AndroidKeyAttestationOutcome.Rejected("software-attestation-security-level-rejected")
        }

        if (requireLockedBootloader && parsed.deviceLocked != true) {
            return AndroidKeyAttestationOutcome.Rejected("unlocked-bootloader-or-missing-root-of-trust")
        }

        if (requireVerifiedBoot && parsed.verifiedBootState != VerifiedBootState.VERIFIED) {
            return AndroidKeyAttestationOutcome.Rejected("unverified-boot-state:${parsed.verifiedBootState}")
        }

        return AndroidKeyAttestationOutcome.Verified(parsed)
    }

    internal fun parseKeyDescription(
        extensionValueDer: ByteArray,
        rootSha256Hex: String,
        leafSerial: BigInteger,
    ): ParsedKeyAttestation {
        val seq = Asn1DerParser.parseExtensionValue(extensionValueDer)
        require(seq.tagClass == Asn1DerParser.CLASS_UNIVERSAL && seq.tagNumber == Asn1DerParser.TAG_SEQUENCE) {
            "Expected KeyDescription SEQUENCE"
        }
        require(seq.children.size >= 8) { "KeyDescription expected >=8 fields, got ${seq.children.size}" }

        val attestationVersion = seq.children[0].asUnsignedInt()
        val attestationLevel = AndroidAttestationSecurityLevel.fromCode(seq.children[1].asUnsignedInt())
        val keymasterLevel = AndroidAttestationSecurityLevel.fromCode(seq.children[3].asUnsignedInt())
        val challenge = seq.children[4].content

        val rootOfTrust = findRootOfTrust(seq.children[7]) ?: findRootOfTrust(seq.children[6])
        return ParsedKeyAttestation(
            attestationVersion = attestationVersion,
            attestationSecurityLevel = attestationLevel,
            keymasterSecurityLevel = keymasterLevel,
            challenge = challenge,
            verifiedBootState = rootOfTrust?.second,
            deviceLocked = rootOfTrust?.first,
            rootSha256Hex = rootSha256Hex,
            leafSerial = leafSerial,
        )
    }

    private fun findRootOfTrust(authList: DerElement): Pair<Boolean, VerifiedBootState>? {
        val tag704 = authList.children.firstOrNull {
            it.tagClass == Asn1DerParser.CLASS_CONTEXT_SPECIFIC && it.tagNumber == 704
        } ?: return null
        val rootSeq = tag704.children.firstOrNull() ?: return null
        if (rootSeq.children.size < 3) return null
        val deviceLocked = rootSeq.children[1].asBoolean()
        val bootState = VerifiedBootState.fromCode(rootSeq.children[2].asUnsignedInt())
        return deviceLocked to bootState
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    public companion object {
        public const val OID_ANDROID_KEY_ATTESTATION: String = "1.3.6.1.4.1.11129.2.1.17"
    }
}
