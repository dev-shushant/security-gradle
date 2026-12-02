package com.apparmorx.verifier

import com.apparmorx.attest.AttestationHeaders
import com.apparmorx.attest.AttestationResult
import com.apparmorx.attest.RequestBinding
import com.apparmorx.telemetry.HmacSha256
import com.apparmorx.telemetry.OtlpLogExporter
import com.apparmorx.telemetry.SecurityEvent
import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class VerifierSuiteTest {
    @Test
    fun requestBindingVerifierRejectsReplayAndBodyTamperingAndSkew() = runTest {
        var now = 1_750_000_000L
        val verifier = RequestBindingVerifier(
            replayCache = InMemoryNonceReplayCache(clockEpochSec = { now }),
            allowedSkewSeconds = 300L,
            clockEpochSec = { now },
        )

        val body = "{\"amount\":100}".encodeToByteArray()
        val binding = RequestBinding.compute("POST", "/v1/pay?c=1", now - 30L, "nonce-unique-1", body)
        val headers = mapOf(
            AttestationHeaders.TIMESTAMP to binding.epochSeconds.toString(),
            AttestationHeaders.NONCE to binding.nonceUuid,
            AttestationHeaders.REQUEST_HASH to binding.requestHashBase64Url,
        )

        assertIs<RequestBindingValidation.Valid>(verifier.validate("POST", "/v1/pay?c=1", body, headers))

        // Replay exact same nonce -> rejected
        val replay = assertIs<RequestBindingValidation.Invalid>(verifier.validate("POST", "/v1/pay?c=1", body, headers))
        assertEquals("replayed-nonce", replay.reason)

        // Body tampering -> request hash mismatch
        val tamperedHeaders = headers + (AttestationHeaders.NONCE to "nonce-unique-2")
        val tamperBinding = RequestBinding.compute("POST", "/v1/pay?c=1", now - 30L, "nonce-unique-2", body)
        val tamperCheck = assertIs<RequestBindingValidation.Invalid>(
            verifier.validate(
                "POST",
                "/v1/pay?c=1",
                "{\"amount\":999}".encodeToByteArray(),
                tamperedHeaders + (AttestationHeaders.REQUEST_HASH to tamperBinding.requestHashBase64Url),
            ),
        )
        assertEquals("request-hash-mismatch", tamperCheck.reason)

        // Timestamp outside +/-300s replay window -> rejected
        val stale = assertIs<RequestBindingValidation.Invalid>(
            verifier.validate(
                "POST",
                "/v1/pay?c=1",
                body,
                mapOf(
                    AttestationHeaders.TIMESTAMP to (now - 301L).toString(),
                    AttestationHeaders.NONCE to "nonce-unique-3",
                ),
            ),
        )
        assertEquals("timestamp-outside-replay-window", stale.reason)
    }

    @Test
    fun androidKeyAttestationVerifiesChainOidRootOfTrustAndEcdsaSignature() {
        val rootKp = generateEcP256()
        val leafKp = generateEcP256()
        val binding = RequestBinding.compute("POST", "/v1/transfer", 1_750_000_000L, "nonce-ka-1", "hi".encodeToByteArray())

        val extDer = buildAndroidKeyAttestationExtensionDer(
            securityLevel = 2, // StrongBox
            challenge = binding.clientDataHash,
            deviceLocked = true,
            verifiedBootState = 0, // Verified
        )
        val rootCert = buildX509Certificate(
            subjectCn = "AppArmorX Test Root",
            issuerCn = "AppArmorX Test Root",
            subjectKey = rootKp.public,
            signingKey = rootKp.private,
            serial = BigInteger.ONE,
            isCa = true,
        )
        val leafCert = buildX509Certificate(
            subjectCn = "AppArmorX Leaf Key",
            issuerCn = "AppArmorX Test Root",
            subjectKey = leafKp.public,
            signingKey = rootKp.private,
            serial = BigInteger.TWO,
            isCa = false,
            extensionOid = AndroidKeyAttestationVerifier.OID_ANDROID_KEY_ATTESTATION,
            extensionValue = extDer,
        )

        val sig = Signature.getInstance("SHA256withECDSA").run {
            initSign(leafKp.private)
            update(binding.canonicalString.encodeToByteArray())
            sign()
        }
        val b64 = Base64.getUrlEncoder().withoutPadding()
        val envelope = "${b64.encodeToString(leafCert)}.${b64.encodeToString(rootCert)}~${b64.encodeToString(sig)}"
        val rootSha = MessageDigest.getInstance("SHA-256").digest(rootCert).joinToString("") { "%02x".format(it) }

        val verifier = AndroidKeyAttestationVerifier(
            trustedRootCertSha256Hex = setOf(rootSha),
            requireTrustedRoot = true,
            requireHardwareSecurityLevel = true,
            requireVerifiedBoot = true,
            requireLockedBootloader = true,
        )

        val verified = assertIs<AndroidKeyAttestationOutcome.Verified>(verifier.verifyEnvelope(envelope, binding))
        assertEquals(AndroidAttestationSecurityLevel.STRONGBOX, verified.attestation.attestationSecurityLevel)
        assertEquals(true, verified.attestation.deviceLocked)
        assertEquals(VerifiedBootState.VERIFIED, verified.attestation.verifiedBootState)

        // Challenge mismatch rejected
        val otherBinding = RequestBinding.compute("POST", "/v1/transfer", 1_750_000_000L, "other-nonce", "hi".encodeToByteArray())
        val wrongSig = Signature.getInstance("SHA256withECDSA").run {
            initSign(leafKp.private)
            update(otherBinding.canonicalString.encodeToByteArray())
            sign()
        }
        val mismatchEnv = "${b64.encodeToString(leafCert)}.${b64.encodeToString(rootCert)}~${b64.encodeToString(wrongSig)}"
        val rejected = assertIs<AndroidKeyAttestationOutcome.Rejected>(verifier.verifyEnvelope(mismatchEnv, otherBinding))
        assertEquals("attestation-challenge-mismatch", rejected.reason)
    }

    @Test
    fun appleAppAttestVerifiesAttestationObjectAndMonotonicSignCountAssertions() = runTest {
        val teamId = "TEAM123456"
        val bundleId = "com.apparmorx.sample"
        val rpIdHash = MessageDigest.getInstance("SHA-256").digest("$teamId.$bundleId".encodeToByteArray())
        val rootKp = generateEcP256()
        val leafKp = generateEcP256()
        val challengeHash = MessageDigest.getInstance("SHA-256").digest("server-challenge".encodeToByteArray())

        val authData = ByteArrayOutputStream().apply {
            write(rpIdHash) // 32 bytes
            write(0x41) // flags (AT + UP)
            write(byteArrayOf(0, 0, 0, 0)) // signCount = 0
            write(AppleAppAttestVerifier.AAGUID_PROD) // 16 bytes
        }.toByteArray()

        val expectedNonce = MessageDigest.getInstance("SHA-256").digest(authData + challengeHash)
        val appleExtDer = derSequence(derContextExplicit(1, derOctetString(expectedNonce)))

        val rootCert = buildX509Certificate("Apple Test Root", "Apple Test Root", rootKp.public, rootKp.private, BigInteger.ONE, isCa = true)
        val leafCert = buildX509Certificate(
            "Apple Attest Leaf",
            "Apple Test Root",
            leafKp.public,
            rootKp.private,
            BigInteger.TEN,
            isCa = false,
            extensionOid = AppleAppAttestVerifier.OID_APPLE_APP_ATTEST_NONCE,
            extensionValue = appleExtDer,
        )

        val rootFp = MessageDigest.getInstance("SHA-256").digest(rootCert).joinToString("") { "%02x".format(it) }
        val verifier = AppleAppAttestVerifier(
            teamId = teamId,
            bundleId = bundleId,
            trustedRootCertSha256Hex = setOf(rootFp),
            requireTrustedRoot = true,
        )

        val attestCbor = cborMap(
            "fmt" to cborText("apple-appattest"),
            "authData" to cborBytes(authData),
            "attStmt" to cborMap(
                "x5c" to cborArray(listOf(cborBytes(leafCert), cborBytes(rootCert))),
            ),
        )
        val b64 = Base64.getUrlEncoder().withoutPadding()
        val attested = assertIs<AppleAppAttestOutcome.AttestedKey>(
            verifier.verifyAttestationObject("key-ios-1", b64.encodeToString(attestCbor), challengeHash),
        )
        assertEquals("key-ios-1", attested.key.keyId)

        // Sign assertion #1 (signCount = 1)
        val binding1 = RequestBinding.compute("POST", "/v1/checkout", 1_750_000_000L, "n1", "order".encodeToByteArray())
        val assertion1 = buildSignedAssertionCbor(rpIdHash, 1, binding1.clientDataHash, leafKp.private)
        val verified1 = assertIs<AppleAppAttestOutcome.VerifiedAssertion>(
            verifier.verifyAssertion("key-ios-1", b64.encodeToString(assertion1), binding1),
        )
        assertEquals(1L, verified1.signCount)

        // Cloned / replayed signCount = 1 must be rejected
        val binding2 = RequestBinding.compute("POST", "/v1/checkout", 1_750_000_005L, "n2", "order".encodeToByteArray())
        val clonedAssertion = buildSignedAssertionCbor(rpIdHash, 1, binding2.clientDataHash, leafKp.private)
        val rejected = assertIs<AppleAppAttestOutcome.Rejected>(
            verifier.verifyAssertion("key-ios-1", b64.encodeToString(clonedAssertion), binding2),
        )
        assertTrue(rejected.reason.startsWith("monotonic-signcount-violation"))
    }

    @Test
    fun playIntegrityDecryptsLocalJweAndHmacTelemetryVerifierWorks() = runTest {
        val aesKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val es256Kp = generateEcP256()
        val b64 = Base64.getUrlEncoder().withoutPadding()

        val jwsHeader = b64.encodeToString("""{"alg":"ES256"}""".encodeToByteArray())
        val jwsPayload = b64.encodeToString("""{"requestDetails":{"requestHash":"abc"}}""".encodeToByteArray())
        val signingInput = "$jwsHeader.$jwsPayload".encodeToByteArray()
        val derSig = Signature.getInstance("SHA256withECDSA").run {
            initSign(es256Kp.private)
            update(signingInput)
            sign()
        }
        val jwsCompact = "$jwsHeader.$jwsPayload.${b64.encodeToString(derSig)}"

        val jweHeader = b64.encodeToString("""{"alg":"dir","enc":"A256GCM"}""".encodeToByteArray())
        val iv = ByteArray(12) { (it + 1).toByte() }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, aesKey, GCMParameterSpec(128, iv))
            updateAAD(jweHeader.encodeToByteArray())
        }
        val encrypted = cipher.doFinal(jwsCompact.encodeToByteArray())
        val ct = encrypted.copyOfRange(0, encrypted.size - 16)
        val tag = encrypted.copyOfRange(encrypted.size - 16, encrypted.size)
        val jweCompact = "$jweHeader..${b64.encodeToString(iv)}.${b64.encodeToString(ct)}.${b64.encodeToString(tag)}"

        val unwrapped = PlayIntegrityVerifier.decryptLocalJweAndVerifyJws(jweCompact, aesKey, es256Kp.public)
        assertEquals("""{"requestDetails":{"requestHash":"abc"}}""", unwrapped)

        // End-to-end unified AppArmorXRequestVerifier
        val binding = RequestBinding.compute("GET", "/v1/balance", 1_750_000_000L, "nonce-pi-1")
        val piVerifier = PlayIntegrityVerifier("com.apparmorx.sample") { _ ->
            Result.success(
                PlayIntegrityVerdict(
                    requestPackageName = "com.apparmorx.sample",
                    requestHash = binding.requestHashBase64Url,
                    timestampMillis = 1_750_000_000_000L,
                    appRecognitionVerdict = "PLAY_RECOGNIZED",
                    deviceRecognitionVerdicts = setOf("MEETS_DEVICE_INTEGRITY"),
                ),
            )
        }
        val unified = AppArmorXRequestVerifier(
            bindingVerifier = RequestBindingVerifier(clockEpochSec = { 1_750_000_010L }),
            playIntegrityVerifier = piVerifier,
        )
        val headers = AttestationResult.Success(
            AttestationHeaders.PLATFORM_ANDROID_PLAY_INTEGRITY,
            "jwe-token",
            null,
            binding,
        ).toHeaders()
        assertIs<VerifiedRequestOutcome.Verified>(
            unified.verifyRequest("GET", "/v1/balance", ByteArray(0), headers),
        )

        // HMAC telemetry signature
        val telemetryBody = """{"event":"probe","status":"DETECTED"}""".encodeToByteArray()
        val hmac = HmacSha256.macHex("secret-hmac-key".encodeToByteArray(), telemetryBody)
        assertTrue(HmacTelemetryVerifier.verifySignature("secret-hmac-key", telemetryBody, "sha256=$hmac"))
        assertFalse(HmacTelemetryVerifier.verifySignature("wrong-key", telemetryBody, hmac))
    }

    @Test
    fun playIntegrityGoogleApiClientAndHttpVerifierEndToEndOverHttpServer() = runBlocking {
        val now = 1_750_000_000L
        val body = """{"transfer":42}""".encodeToByteArray()
        val binding = RequestBinding.compute("POST", "/v1/pay?tier=pro", now, "nonce-http-1", body)

        // Start mock Google Play Integrity decode endpoint
        val googleMock = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        googleMock.createContext("/v1/com.apparmorx.sample:decodeIntegrityToken") { exchange ->
            assertEquals("Bearer oauth-test-token", exchange.requestHeaders.getFirst("Authorization"))
            val resp = """
                {
                  "tokenPayloadExternal": {
                    "requestDetails": {
                      "requestPackageName": "com.apparmorx.sample",
                      "requestHash": "${binding.requestHashBase64Url}",
                      "timestampMillis": "${now * 1000L}"
                    },
                    "appIntegrity": {
                      "appRecognitionVerdict": "PLAY_RECOGNIZED",
                      "certificateSha256Digest": ["cert-digest-abc"]
                    },
                    "deviceIntegrity": {
                      "deviceRecognitionVerdict": ["MEETS_STRONG_INTEGRITY", "MEETS_DEVICE_INTEGRITY"]
                    }
                  }
                }
            """.trimIndent().encodeToByteArray()
            exchange.responseHeaders.set("Content-Type", "application/json")
            exchange.sendResponseHeaders(200, resp.size.toLong())
            exchange.responseBody.use { it.write(resp) }
        }
        googleMock.start()

        val piClient = PlayIntegrityGoogleApiClient(
            packageName = "com.apparmorx.sample",
            accessTokenProvider = { "oauth-test-token" },
            apiBaseUrl = "http://127.0.0.1:${googleMock.address.port}",
        )
        val httpVerifier = AppArmorXHttpVerifier(
            AppArmorXRequestVerifier(
                bindingVerifier = RequestBindingVerifier(clockEpochSec = { now + 5L }),
                playIntegrityVerifier = PlayIntegrityVerifier(
                    expectedPackageName = "com.apparmorx.sample",
                    expectedCertSha256Digests = setOf("cert-digest-abc"),
                    decoder = piClient,
                ),
            ),
        )

        // Start target API server protected by AppArmorXHttpVerifier
        val apiServer = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        apiServer.createContext("/v1/pay") { exchange ->
            runBlocking {
                val res = httpVerifier.handleJdkExchange(exchange)
                if (res.allowed) {
                    val ok = res.jsonBody.encodeToByteArray()
                    exchange.responseHeaders.set("Content-Type", "application/json")
                    exchange.sendResponseHeaders(200, ok.size.toLong())
                    exchange.responseBody.use { it.write(ok) }
                }
            }
        }
        apiServer.start()

        try {
            val client = HttpClient.newHttpClient()
            val reqBuilder = HttpRequest.newBuilder()
                .uri(URI.create("http://127.0.0.1:${apiServer.address.port}/v1/pay?tier=pro"))
                .POST(HttpRequest.BodyPublishers.ofByteArray(body))
            val headers = AttestationResult.Success(
                platform = AttestationHeaders.PLATFORM_ANDROID_PLAY_INTEGRITY,
                tokenOrAssertion = "pi-live-token",
                keyId = null,
                binding = binding,
            ).toHeaders()
            headers.forEach { (k, v) -> reqBuilder.header(k, v) }

            val okResponse = client.send(reqBuilder.build(), HttpResponse.BodyHandlers.ofString())
            assertEquals(200, okResponse.statusCode())
            assertTrue(okResponse.body().contains("\"allowed\":true"))

            // Replay same nonce -> automatic 403 rejection
            val replayResponse = client.send(reqBuilder.build(), HttpResponse.BodyHandlers.ofString())
            assertEquals(403, replayResponse.statusCode())
            assertTrue(replayResponse.body().contains("replayed-nonce"))
        } finally {
            apiServer.stop(0)
            googleMock.stop(0)
        }
    }

    @Test
    fun otlpTelemetryVerifierParsesOtlpJsonAndValidatesHmac() {
        val event = SecurityEvent(
            eventId = "evt-otlp-9",
            timestampSeconds = 1_750_000_000L,
            applicationId = "com.apparmorx.sample",
            policySequence = 7L,
            detectedChecks = listOf("frida-maps"),
            unavailableChecks = listOf("play-integrity"),
            osVersion = 35,
            abi = "arm64-v8a",
            eventType = "incident",
            protectionState = "RESTRICTED",
        )
        val otlpJson = OtlpLogExporter.toOtlpLogsJson(event, serviceName = "apparmorx-sample").encodeToByteArray()
        val secret = "otlp-hmac-secret"
        val sigHeader = "sha256=${HmacSha256.macHex(secret.encodeToByteArray(), otlpJson)}"

        val accepted = assertIs<OtlpIngestOutcome.Accepted>(
            OtlpTelemetryVerifier.verifyAndParse(otlpJson, hmacSecret = secret, signatureHeader = sigHeader),
        )
        assertEquals(1, accepted.records.size)
        val rec = accepted.records.first()
        assertEquals("apparmorx-sample", rec.serviceName)
        assertEquals("com.apparmorx.sample", rec.applicationId)
        assertEquals("evt-otlp-9", rec.eventId)
        assertEquals("RESTRICTED", rec.protectionState)
        assertEquals(listOf("frida-maps"), rec.detectedChecks)
        assertEquals(listOf("play-integrity"), rec.unavailableChecks)
        assertEquals(7L, rec.policySequence)

        val rejected = assertIs<OtlpIngestOutcome.Rejected>(
            OtlpTelemetryVerifier.verifyAndParse(otlpJson, hmacSecret = secret, signatureHeader = "sha256=bad"),
        )
        assertEquals("invalid-hmac-signature", rejected.reason)
    }

    @Test
    fun fileBackedNonceCacheAndAppAttestRegistryPersistAcrossInstances() = runTest {
        val dir = java.nio.file.Files.createTempDirectory("apparmorx-persist-test").toFile()
        try {
            var now = 1_750_000_000L
            val noncesFile = java.io.File(dir, "nonces.tsv")
            val cache1 = FileBackedNonceReplayCache(noncesFile, clockEpochSec = { now })
            assertTrue(cache1.markIfUnused("nonce-persist-1", ttlSeconds = 120L))
            assertFalse(cache1.markIfUnused("nonce-persist-1", ttlSeconds = 120L))

            // Restarted instance reads persisted nonce from disk and still rejects replay
            val cache2 = FileBackedNonceReplayCache(noncesFile, clockEpochSec = { now + 30L })
            assertFalse(cache2.markIfUnused("nonce-persist-1", ttlSeconds = 120L))

            // After TTL expiry, restarted instance allows reuse cleanly
            val cache3 = FileBackedNonceReplayCache(noncesFile, clockEpochSec = { now + 200L })
            assertTrue(cache3.markIfUnused("nonce-persist-1", ttlSeconds = 120L))

            val keysFile = java.io.File(dir, "apple_keys.tsv")
            val kp = generateEcP256()
            val reg1 = FileBackedAppAttestKeyRegistry(keysFile)
            reg1.register(RegisteredAppleAttestKey("key-persist-1", kp.public, signCount = 0L, isDevelopmentEnvironment = false))
            assertTrue(reg1.compareAndAdvanceSignCount("key-persist-1", 5L))
            assertFalse(reg1.compareAndAdvanceSignCount("key-persist-1", 5L))

            val reg2 = FileBackedAppAttestKeyRegistry(keysFile)
            val restored = reg2.get("key-persist-1")
            assertEquals(5L, restored?.signCount)
            assertFalse(reg2.compareAndAdvanceSignCount("key-persist-1", 4L))
            assertTrue(reg2.compareAndAdvanceSignCount("key-persist-1", 6L))

            // Also verify blocking wrapper works
            val blockingVerifier = AppArmorXHttpVerifier(
                AppArmorXRequestVerifier(
                    bindingVerifier = RequestBindingVerifier(clockEpochSec = { now }),
                    allowUnavailable = true,
                ),
            )
            val b = RequestBinding.compute("GET", "/v1/health", now, "nonce-blk-1")
            val blockRes = blockingVerifier.verifyHttpRequestBlocking(
                "GET",
                "/v1/health",
                ByteArray(0),
                mapOf(
                    AttestationHeaders.PLATFORM to AttestationHeaders.PLATFORM_IOS_APP_ATTEST,
                    AttestationHeaders.TIMESTAMP to b.epochSeconds.toString(),
                    AttestationHeaders.NONCE to b.nonceUuid,
                    AttestationHeaders.REQUEST_HASH to b.requestHashBase64Url,
                    "X-AppArmorX-Attest-Unavailable" to "simulator-unavailable",
                ),
            )
            assertTrue(blockRes.allowed)
            assertEquals(200, blockRes.httpStatus)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun jdbcNonceCacheAndAppAttestRegistryWorkWithStandardDataSource() = runTest {
        val nonces = linkedMapOf<String, Long>()
        val keys = linkedMapOf<String, Array<Any>>()
        var now = 1_750_000_000L

        val dataSource = createMockJdbcDataSource(nonces, keys)
        val jdbcNonces = JdbcNonceReplayCache(dataSource, tableName = "test_nonces", clockEpochSec = { now })
        assertTrue(jdbcNonces.schemaSql().contains("CREATE TABLE IF NOT EXISTS test_nonces"))
        assertTrue(jdbcNonces.markIfUnused("jdbc-n1", ttlSeconds = 60L))
        assertFalse(jdbcNonces.markIfUnused("jdbc-n1", ttlSeconds = 60L))
        now += 61L
        assertTrue(jdbcNonces.markIfUnused("jdbc-n1", ttlSeconds = 60L))

        val kp = generateEcP256()
        val jdbcKeys = JdbcAppAttestKeyRegistry(dataSource, tableName = "test_keys")
        assertTrue(jdbcKeys.schemaSql().contains("CREATE TABLE IF NOT EXISTS test_keys"))
        jdbcKeys.register(RegisteredAppleAttestKey("jdbc-k1", kp.public, signCount = 2L, isDevelopmentEnvironment = true))
        val loaded = jdbcKeys.get("jdbc-k1")
        assertEquals(2L, loaded?.signCount)
        assertEquals(true, loaded?.isDevelopmentEnvironment)
        assertTrue(jdbcKeys.compareAndAdvanceSignCount("jdbc-k1", 3L))
        assertFalse(jdbcKeys.compareAndAdvanceSignCount("jdbc-k1", 3L))
        assertEquals(3L, jdbcKeys.get("jdbc-k1")?.signCount)
    }

    private fun createMockJdbcDataSource(
        nonces: MutableMap<String, Long>,
        keys: MutableMap<String, Array<Any>>,
    ): javax.sql.DataSource {
        val dsProxy = java.lang.reflect.Proxy.newProxyInstance(
            javax.sql.DataSource::class.java.classLoader,
            arrayOf(javax.sql.DataSource::class.java),
        ) { _, method, _ ->
            if (method.name == "getConnection") {
                createMockConnection(nonces, keys)
            } else {
                null
            }
        }
        return dsProxy as javax.sql.DataSource
    }

    private fun createMockConnection(
        nonces: MutableMap<String, Long>,
        keys: MutableMap<String, Array<Any>>,
    ): java.sql.Connection {
        val conn = java.lang.reflect.Proxy.newProxyInstance(
            java.sql.Connection::class.java.classLoader,
            arrayOf(java.sql.Connection::class.java),
        ) { _, method, args ->
            when (method.name) {
                "close" -> Unit
                "prepareStatement" -> createMockStatement(args[0] as String, nonces, keys)
                else -> null
            }
        }
        return conn as java.sql.Connection
    }

    private fun createMockStatement(
        sql: String,
        nonces: MutableMap<String, Long>,
        keys: MutableMap<String, Array<Any>>,
    ): java.sql.PreparedStatement {
        val params = mutableMapOf<Int, Any>()
        val stmt = java.lang.reflect.Proxy.newProxyInstance(
            java.sql.PreparedStatement::class.java.classLoader,
            arrayOf(java.sql.PreparedStatement::class.java),
        ) { _, method, args ->
            when (method.name) {
                "setString" -> {
                    params[args[0] as Int] = args[1] as String
                    Unit
                }
                "setLong" -> {
                    params[args[0] as Int] = args[1] as Long
                    Unit
                }
                "setBoolean" -> {
                    params[args[0] as Int] = args[1] as Boolean
                    Unit
                }
                "close" -> Unit
                "executeUpdate" -> when {
                    sql.startsWith("DELETE FROM") && sql.contains("test_nonces") -> {
                        val n = params[1] as String
                        val now = params[2] as Long
                        if ((nonces[n] ?: Long.MAX_VALUE) < now) {
                            nonces.remove(n)
                            1
                        } else {
                            0
                        }
                    }
                    sql.startsWith("INSERT INTO") && sql.contains("test_nonces") -> {
                        val n = params[1] as String
                        val exp = params[2] as Long
                        if (nonces.containsKey(n)) throw java.sql.SQLException("Duplicate nonce")
                        nonces[n] = exp
                        1
                    }
                    sql.startsWith("UPDATE") && sql.contains("test_keys") && sql.contains("sign_count < ?") -> {
                        val newCount = params[1] as Long
                        val keyId = params[2] as String
                        val row = keys[keyId]
                        if (row != null && (row[1] as Long) < newCount) {
                            row[1] = newCount
                            1
                        } else {
                            0
                        }
                    }
                    sql.startsWith("UPDATE") && sql.contains("test_keys") -> {
                        val keyId = params[4] as String
                        if (keys.containsKey(keyId)) {
                            keys[keyId] = arrayOf(params[1]!!, params[2]!!, params[3]!!)
                            1
                        } else {
                            0
                        }
                    }
                    sql.startsWith("INSERT INTO") && sql.contains("test_keys") -> {
                        keys[params[1] as String] = arrayOf(params[2]!!, params[3]!!, params[4]!!)
                        1
                    }
                    else -> 0
                }
                "executeQuery" -> {
                    val keyId = params[1] as String
                    val row = keys[keyId]
                    var cursor = -1
                    java.lang.reflect.Proxy.newProxyInstance(
                        java.sql.ResultSet::class.java.classLoader,
                        arrayOf(java.sql.ResultSet::class.java),
                    ) { _, rsMethod, rsArgs ->
                        when (rsMethod.name) {
                            "next" -> {
                                cursor++
                                cursor == 0 && row != null
                            }
                            "getString" -> row!![0] as String
                            "getLong" -> row!![1] as Long
                            "getBoolean" -> row!![2] as Boolean
                            "close" -> Unit
                            else -> null
                        }
                    }
                }
                else -> null
            }
        }
        return stmt as java.sql.PreparedStatement
    }

    private fun generateEcP256(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private fun buildSignedAssertionCbor(
        rpIdHash: ByteArray,
        signCount: Int,
        clientDataHash: ByteArray,
        privateKey: PrivateKey,
    ): ByteArray {
        val authData = ByteArrayOutputStream().apply {
            write(rpIdHash)
            write(0x01)
            write(byteArrayOf(0, 0, (signCount ushr 8).toByte(), signCount.toByte()))
        }.toByteArray()
        val nonce = MessageDigest.getInstance("SHA-256").digest(authData + clientDataHash)
        val sig = Signature.getInstance("SHA256withECDSA").run {
            initSign(privateKey)
            update(nonce)
            sign()
        }
        return cborMap(
            "authenticatorData" to cborBytes(authData),
            "signature" to cborBytes(sig),
        )
    }

    // Minimal pure-Kotlin DER X.509 certificate generator for verifier tests (zero third-party test deps)
    private fun buildX509Certificate(
        subjectCn: String,
        issuerCn: String,
        subjectKey: PublicKey,
        signingKey: PrivateKey,
        serial: BigInteger,
        isCa: Boolean,
        extensionOid: String? = null,
        extensionValue: ByteArray? = null,
    ): ByteArray {
        val version = derContextExplicit(0, derInteger(BigInteger.valueOf(2)))
        val serialDer = derInteger(serial)
        val sigAlg = derSequence(derOid("1.2.840.10045.4.3.2")) // ecdsa-with-SHA256
        val issuer = derName(issuerCn)
        val validity = derSequence(derUtcTime("250101000000Z"), derUtcTime("350101000000Z"))
        val subject = derName(subjectCn)
        val spki = subjectKey.encoded

        val extensions = mutableListOf<ByteArray>()
        val basicConstraints = if (isCa) derSequence(byteArrayOf(0x01, 0x01, 0xFF.toByte())) else derSequence()
        extensions += derSequence(derOid("2.5.29.19"), derOctetString(basicConstraints))
        if (extensionOid != null && extensionValue != null) {
            extensions += derSequence(derOid(extensionOid), derOctetString(extensionValue))
        }
        val extWrapper = derContextExplicit(3, derSequence(*extensions.toTypedArray()))

        val tbs = derSequence(version, serialDer, sigAlg, issuer, validity, subject, spki, extWrapper)
        val sigBytes = Signature.getInstance("SHA256withECDSA").run {
            initSign(signingKey)
            update(tbs)
            sign()
        }
        return derSequence(tbs, sigAlg, derBitString(sigBytes))
    }

    private fun buildAndroidKeyAttestationExtensionDer(
        securityLevel: Int,
        challenge: ByteArray,
        deviceLocked: Boolean,
        verifiedBootState: Int,
    ): ByteArray {
        val rootOfTrustSeq = derSequence(
            derOctetString(ByteArray(32) { 1 }),
            byteArrayOf(0x01, 0x01, if (deviceLocked) 0xFF.toByte() else 0x00),
            derEnumerated(verifiedBootState),
        )
        val tag704 = derHighContextExplicit(704, rootOfTrustSeq)
        val teeAuthList = derSequence(tag704)
        val swAuthList = derSequence()
        return derSequence(
            derInteger(BigInteger.valueOf(4)),
            derEnumerated(securityLevel),
            derInteger(BigInteger.valueOf(41)),
            derEnumerated(securityLevel),
            derOctetString(challenge),
            derOctetString(ByteArray(0)),
            swAuthList,
            teeAuthList,
        )
    }

    private fun derName(cn: String): ByteArray {
        val attr = derSequence(derOid("2.5.4.3"), derTlv(0x0C, cn.encodeToByteArray()))
        val rdn = derTlv(0x31, attr)
        return derSequence(rdn)
    }

    private fun derSequence(vararg items: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        for (item in items) out.write(item)
        return derTlv(0x30, out.toByteArray())
    }

    private fun derInteger(value: BigInteger): ByteArray = derTlv(0x02, value.toByteArray())
    private fun derEnumerated(value: Int): ByteArray = derTlv(0x0A, byteArrayOf(value.toByte()))
    private fun derOctetString(bytes: ByteArray): ByteArray = derTlv(0x04, bytes)
    private fun derBitString(bytes: ByteArray): ByteArray = derTlv(0x03, byteArrayOf(0x00) + bytes)
    private fun derUtcTime(s: String): ByteArray = derTlv(0x17, s.encodeToByteArray())
    private fun derContextExplicit(tagNum: Int, inner: ByteArray): ByteArray = derTlv(0xA0 or tagNum, inner)

    private fun derHighContextExplicit(tagNum: Int, inner: ByteArray): ByteArray {
        val header = ByteArrayOutputStream()
        header.write(0xBF) // class=2 (context), constructed=1, tag=31
        val b1 = (tagNum ushr 7) and 0x7F
        val b2 = tagNum and 0x7F
        if (b1 > 0) header.write(b1 or 0x80)
        header.write(b2)
        val lenBytes = encodeDerLength(inner.size)
        header.write(lenBytes)
        header.write(inner)
        return header.toByteArray()
    }

    private fun derOid(oid: String): ByteArray {
        val parts = oid.split('.').map { it.toInt() }
        val out = ByteArrayOutputStream()
        out.write(parts[0] * 40 + parts[1])
        for (i in 2 until parts.size) {
            var v = parts[i]
            val stack = ArrayDeque<Int>()
            stack.addFirst(v and 0x7F)
            v = v ushr 7
            while (v > 0) {
                stack.addFirst((v and 0x7F) or 0x80)
                v = v ushr 7
            }
            for (b in stack) out.write(b)
        }
        return derTlv(0x06, out.toByteArray())
    }

    private fun derTlv(tag: Int, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        out.write(encodeDerLength(content.size))
        out.write(content)
        return out.toByteArray()
    }

    private fun encodeDerLength(len: Int): ByteArray = when {
        len < 0x80 -> byteArrayOf(len.toByte())
        len < 0x100 -> byteArrayOf(0x81.toByte(), len.toByte())
        else -> byteArrayOf(0x82.toByte(), (len ushr 8).toByte(), len.toByte())
    }

    // Minimal CBOR encoder for verifier tests
    private fun cborHeader(major: Int, length: Int): ByteArray = when {
        length < 24 -> byteArrayOf(((major shl 5) or length).toByte())
        length < 256 -> byteArrayOf(((major shl 5) or 24).toByte(), length.toByte())
        else -> byteArrayOf(((major shl 5) or 25).toByte(), (length ushr 8).toByte(), length.toByte())
    }

    private fun cborText(s: String): ByteArray {
        val b = s.encodeToByteArray()
        return cborHeader(3, b.size) + b
    }

    private fun cborBytes(b: ByteArray): ByteArray = cborHeader(2, b.size) + b

    private fun cborArray(items: List<ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(cborHeader(4, items.size))
        for (item in items) out.write(item)
        return out.toByteArray()
    }

    private fun cborMap(vararg entries: Pair<String, ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(cborHeader(5, entries.size))
        for ((k, v) in entries) {
            out.write(cborText(k))
            out.write(v)
        }
        return out.toByteArray()
    }
}
