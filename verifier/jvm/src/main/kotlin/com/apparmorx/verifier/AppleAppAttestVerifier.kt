package com.apparmorx.verifier

import com.apparmorx.attest.CanonicalRequestBinding
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.Date
import java.util.concurrent.ConcurrentHashMap

public data class RegisteredAppleAttestKey(
    val keyId: String,
    val publicKey: PublicKey,
    val signCount: Long,
    val isDevelopmentEnvironment: Boolean,
)

public interface AppAttestKeyRegistry {
    public suspend fun get(keyId: String): RegisteredAppleAttestKey?
    public suspend fun register(key: RegisteredAppleAttestKey)
    public suspend fun compareAndAdvanceSignCount(keyId: String, newSignCount: Long): Boolean
}

public class InMemoryAppAttestKeyRegistry : AppAttestKeyRegistry {
    private val map = ConcurrentHashMap<String, RegisteredAppleAttestKey>()

    override suspend fun get(keyId: String): RegisteredAppleAttestKey? = map[keyId]

    override suspend fun register(key: RegisteredAppleAttestKey) {
        map[key.keyId] = key
    }

    override suspend fun compareAndAdvanceSignCount(keyId: String, newSignCount: Long): Boolean {
        while (true) {
            val current = map[keyId] ?: return false
            if (newSignCount <= current.signCount) return false
            val updated = current.copy(signCount = newSignCount)
            if (map.replace(keyId, current, updated)) return true
        }
    }
}

public sealed class AppleAppAttestOutcome {
    public data class AttestedKey(val key: RegisteredAppleAttestKey) : AppleAppAttestOutcome()
    public data class VerifiedAssertion(val keyId: String, val signCount: Long) : AppleAppAttestOutcome()
    public data class Rejected(val reason: String) : AppleAppAttestOutcome()
}

/**
 * Verifies Apple App Attest CBOR `attestationObject` registrations and per-request CBOR
 * `assertion` envelopes against `rpIdHash`, Apple root certificates, nonce extension
 * `1.2.840.113635.100.8.2`, monotonic `signCount`, and ECDSA P-256 signatures.
 */
public class AppleAppAttestVerifier(
    private val teamId: String,
    private val bundleId: String,
    private val keyRegistry: AppAttestKeyRegistry = InMemoryAppAttestKeyRegistry(),
    private val trustedRootCertSha256Hex: Set<String> = emptySet(),
    private val requireTrustedRoot: Boolean = trustedRootCertSha256Hex.isNotEmpty(),
    private val allowDevelopmentAaguid: Boolean = false,
    private val nowMillis: () -> Long = { System.currentTimeMillis() },
) {
    private val expectedRpIdHash: ByteArray =
        MessageDigest.getInstance("SHA-256").digest("$teamId.$bundleId".encodeToByteArray())

    public suspend fun verifyAttestationObject(
        keyId: String,
        attestationObjectBase64Url: String,
        challengeHash32Bytes: ByteArray,
    ): AppleAppAttestOutcome {
        if (challengeHash32Bytes.size != 32) {
            return AppleAppAttestOutcome.Rejected("invalid-challenge-hash-length")
        }
        val raw = try {
            Base64.getUrlDecoder().decode(attestationObjectBase64Url)
        } catch (_: Throwable) {
            return AppleAppAttestOutcome.Rejected("invalid-attestation-base64url")
        }

        val rootMap = (try {
            CborDecoder.decode(raw)
        } catch (t: Throwable) {
            return AppleAppAttestOutcome.Rejected("invalid-attestation-cbor: ${t.message}")
        }) as? CborValue.Map ?: return AppleAppAttestOutcome.Rejected("attestation-not-cbor-map")

        val fmt = (rootMap.text("fmt") as? CborValue.Text)?.value
        if (fmt != "apple-appattest") {
            return AppleAppAttestOutcome.Rejected("unexpected-attestation-format:$fmt")
        }
        val authData = (rootMap.text("authData") as? CborValue.Bytes)?.value
            ?: return AppleAppAttestOutcome.Rejected("missing-authData")
        val attStmt = rootMap.text("attStmt") as? CborValue.Map
            ?: return AppleAppAttestOutcome.Rejected("missing-attStmt")
        val x5c = (attStmt.text("x5c") as? CborValue.Array)?.items
            ?: return AppleAppAttestOutcome.Rejected("missing-x5c")

        val certs = try {
            val cf = CertificateFactory.getInstance("X.509")
            x5c.map { item ->
                val bytes = (item as? CborValue.Bytes)?.value ?: error("x5c item not bytes")
                cf.generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate
            }
        } catch (t: Throwable) {
            return AppleAppAttestOutcome.Rejected("invalid-x5c-certificates: ${t.message}")
        }
        if (certs.isEmpty()) return AppleAppAttestOutcome.Rejected("empty-x5c")

        val nowDate = Date(nowMillis())
        for (cert in certs) {
            try {
                cert.checkValidity(nowDate)
            } catch (_: Throwable) {
                return AppleAppAttestOutcome.Rejected("expired-or-unready-x5c-cert")
            }
        }
        for (i in 0 until certs.size - 1) {
            try {
                certs[i].verify(certs[i + 1].publicKey)
            } catch (_: Throwable) {
                return AppleAppAttestOutcome.Rejected("invalid-x5c-chain-signature")
            }
        }
        val root = certs.last()
        try {
            root.verify(root.publicKey)
        } catch (_: Throwable) {
            return AppleAppAttestOutcome.Rejected("invalid-x5c-root-self-signature")
        }
        if (requireTrustedRoot) {
            val rootFp = sha256(root.encoded).joinToString("") { "%02x".format(it) }
            val normalizedTrusted = trustedRootCertSha256Hex.map { it.lowercase() }.toSet()
            if (rootFp !in normalizedTrusted) {
                return AppleAppAttestOutcome.Rejected("untrusted-apple-app-attest-root")
            }
        }

        if (authData.size < 37) {
            return AppleAppAttestOutcome.Rejected("truncated-authData")
        }
        val rpIdHash = authData.copyOfRange(0, 32)
        if (!MessageDigest.isEqual(rpIdHash, expectedRpIdHash)) {
            return AppleAppAttestOutcome.Rejected("rpid-hash-mismatch")
        }
        val signCount = readUint32BE(authData, 33)
        if (signCount != 0L) {
            return AppleAppAttestOutcome.Rejected("initial-attestation-signcount-nonzero:$signCount")
        }

        val isDevEnv = if (authData.size >= 53) {
            val aaguid = authData.copyOfRange(37, 53)
            when {
                aaguid.contentEquals(AAGUID_PROD) -> false
                aaguid.contentEquals(AAGUID_DEV) -> true
                else -> return AppleAppAttestOutcome.Rejected("unknown-aaguid")
            }
        } else {
            return AppleAppAttestOutcome.Rejected("missing-aaguid")
        }
        if (isDevEnv && !allowDevelopmentAaguid) {
            return AppleAppAttestOutcome.Rejected("development-aaguid-rejected")
        }

        val expectedNonce = sha256(authData + challengeHash32Bytes)
        val leaf = certs.first()
        val extBytes = leaf.getExtensionValue(OID_APPLE_APP_ATTEST_NONCE)
            ?: return AppleAppAttestOutcome.Rejected("missing-apple-nonce-extension")
        val certNonce = try {
            extractAppleNonceFromExtension(extBytes)
        } catch (t: Throwable) {
            return AppleAppAttestOutcome.Rejected("invalid-apple-nonce-extension: ${t.message}")
        }
        if (!MessageDigest.isEqual(expectedNonce, certNonce)) {
            return AppleAppAttestOutcome.Rejected("apple-nonce-mismatch")
        }

        val registered = RegisteredAppleAttestKey(
            keyId = keyId,
            publicKey = leaf.publicKey,
            signCount = 0L,
            isDevelopmentEnvironment = isDevEnv,
        )
        keyRegistry.register(registered)
        return AppleAppAttestOutcome.AttestedKey(registered)
    }

    public suspend fun verifyAssertion(
        keyId: String,
        assertionBase64Url: String,
        binding: CanonicalRequestBinding,
    ): AppleAppAttestOutcome {
        val registered = keyRegistry.get(keyId)
            ?: return AppleAppAttestOutcome.Rejected("unregistered-app-attest-key:$keyId")

        val raw = try {
            Base64.getUrlDecoder().decode(assertionBase64Url)
        } catch (_: Throwable) {
            return AppleAppAttestOutcome.Rejected("invalid-assertion-base64url")
        }

        val map = (try {
            CborDecoder.decode(raw)
        } catch (t: Throwable) {
            return AppleAppAttestOutcome.Rejected("invalid-assertion-cbor: ${t.message}")
        }) as? CborValue.Map ?: return AppleAppAttestOutcome.Rejected("assertion-not-cbor-map")

        val authenticatorData = (map.text("authenticatorData") as? CborValue.Bytes)?.value
            ?: return AppleAppAttestOutcome.Rejected("missing-authenticatorData")
        val signatureBytes = (map.text("signature") as? CborValue.Bytes)?.value
            ?: return AppleAppAttestOutcome.Rejected("missing-signature")

        if (authenticatorData.size < 37) {
            return AppleAppAttestOutcome.Rejected("truncated-authenticatorData")
        }
        if (!MessageDigest.isEqual(authenticatorData.copyOfRange(0, 32), expectedRpIdHash)) {
            return AppleAppAttestOutcome.Rejected("rpid-hash-mismatch")
        }

        val newSignCount = readUint32BE(authenticatorData, 33)
        val nonce = sha256(authenticatorData + binding.clientDataHash)
        val sigValid = try {
            Signature.getInstance("SHA256withECDSA").run {
                initVerify(registered.publicKey)
                update(nonce)
                verify(signatureBytes)
            }
        } catch (_: Throwable) {
            false
        }
        if (!sigValid) {
            return AppleAppAttestOutcome.Rejected("assertion-ecdsa-signature-invalid")
        }

        // Advance signCount atomically only after signature verification succeeds
        if (!keyRegistry.compareAndAdvanceSignCount(keyId, newSignCount)) {
            return AppleAppAttestOutcome.Rejected("monotonic-signcount-violation:$newSignCount")
        }

        return AppleAppAttestOutcome.VerifiedAssertion(keyId = keyId, signCount = newSignCount)
    }

    internal fun extractAppleNonceFromExtension(extensionValueDer: ByteArray): ByteArray {
        val seq = Asn1DerParser.parseExtensionValue(extensionValueDer)
        val tag1 = seq.children.firstOrNull {
            it.tagClass == Asn1DerParser.CLASS_CONTEXT_SPECIFIC && it.tagNumber == 1
        } ?: error("Missing [1] tag in Apple App Attest extension")
        val octet = tag1.children.firstOrNull() ?: return tag1.content
        return if (octet.tagNumber == Asn1DerParser.TAG_OCTET_STRING) octet.content else tag1.content
    }

    private fun readUint32BE(buf: ByteArray, offset: Int): Long =
        ((buf[offset].toLong() and 0xFF) shl 24) or
            ((buf[offset + 1].toLong() and 0xFF) shl 16) or
            ((buf[offset + 2].toLong() and 0xFF) shl 8) or
            (buf[offset + 3].toLong() and 0xFF)

    private fun sha256(bytes: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(bytes)

    private fun CborValue.Map.text(key: String): CborValue? = entries[CborValue.Text(key)]

    public companion object {
        public const val OID_APPLE_APP_ATTEST_NONCE: String = "1.2.840.113635.100.8.2"

        public val AAGUID_PROD: ByteArray = "appattest".encodeToByteArray().copyOf(16)
        public val AAGUID_DEV: ByteArray = "appattestdevelop".encodeToByteArray().copyOf(16)
    }
}
