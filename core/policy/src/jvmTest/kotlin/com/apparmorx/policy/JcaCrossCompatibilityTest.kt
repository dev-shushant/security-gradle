package com.apparmorx.policy

import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

class JcaCrossCompatibilityTest {
    @Test
    fun pureKotlinEd25519AndSha256MatchJcaAcrossGeneratedKeys() {
        repeat(10) { idx ->
            val kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
            val spkiBase64 = Base64.getEncoder().encodeToString(kp.public.encoded)
            val now = 1_750_000_000L + idx
            val payload = (
                "schema=1\nsequence=${100 + idx}\nissued=${now - 10}\nexpires=${now + 3600}\n" +
                    "markers=frida-agent,libfrida-gadget\n"
                ).toByteArray()
            val sig = Signature.getInstance("Ed25519").run {
                initSign(kp.private)
                update(payload)
                sign()
            }
            val envelope = (
                Base64.getEncoder().encodeToString(payload) + "\n" +
                    Base64.getEncoder().encodeToString(sig)
                ).toByteArray()

            val verified = SignedPolicy.verify(envelope, spkiBase64, 100L, now)
            val jcaSha = MessageDigest.getInstance("SHA-256").digest(payload).joinToString("") { "%02x".format(it) }
            assertEquals(jcaSha, verified.sha256)
            assertTrue(Ed25519Verifier.verifySpkiBase64(spkiBase64, payload, sig))

            val pin1 = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest("pin1-$idx".toByteArray()))
            val pin2 = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest("pin2-$idx".toByteArray()))
            val pinPayload = (
                "schema=1\nsequence=${200 + idx}\nissued=${now - 10}\nexpires=${now + 4_060_800}\n" +
                    "emergencyBypassAllPins=false\nrules=api.apparmorx.com|true|$pin1,$pin2\n"
                ).toByteArray()
            val pinSig = Signature.getInstance("Ed25519").run {
                initSign(kp.private)
                update(pinPayload)
                sign()
            }
            val pinEnv = (
                Base64.getEncoder().encodeToString(pinPayload) + "\n" +
                    Base64.getEncoder().encodeToString(pinSig)
                ).toByteArray()
            val res = DefaultSignedManifestVerifier.verifyPinManifest(pinEnv, spkiBase64, 200L, now)
            val manifest = assertIs<ManifestVerificationResult.Verified<PinManifest>>(res).value
            assertEquals(200L + idx, manifest.sequence)
        }
    }
}
