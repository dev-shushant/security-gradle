package com.apparmorx.verifier

import com.apparmorx.attest.AttestationHeaders
import com.apparmorx.attest.AttestationProvider
import com.apparmorx.attest.AttestationResult
import com.apparmorx.attest.CanonicalRequestBinding
import com.apparmorx.core.model.EvidenceItem
import com.apparmorx.core.model.ProtectionState
import com.apparmorx.core.model.Status
import com.apparmorx.pinning.PinEvaluationResult
import com.apparmorx.pinning.PinFailureMode
import com.apparmorx.pinning.SpkiExtractor
import com.apparmorx.pinning.ktor.AppArmorXHttpEngine
import com.apparmorx.policy.DefaultSignedManifestVerifier
import com.apparmorx.policy.ManifestVerificationResult
import com.apparmorx.policy.PinRule
import com.apparmorx.policy.SignedPolicy
import com.apparmorx.rasp.PostureDetector
import com.apparmorx.rasp.RaspConfig
import com.apparmorx.sdk.AppArmorX
import com.apparmorx.sdk.jvm
import com.apparmorx.telemetry.JvmHttpTelemetryTransport
import com.apparmorx.telemetry.TelemetryHeaders
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import io.ktor.client.request.headers
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import kotlinx.coroutines.test.runTest
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.InetSocketAddress
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.spec.ECGenParameterSpec
import java.sql.Connection
import java.sql.PreparedStatement
import java.sql.SQLException
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import javax.sql.DataSource
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertIs
import kotlin.test.assertTrue

class SdkVerifierIntegrationTest {
    @Test
    fun policySignerGeneratesAndSignsPinManifestAndThreatPolicyAcceptedByClient() {
        val kp = AppArmorXPolicySigner.generateEd25519KeyPair()
        val issuedAt = 1_750_000_000L
        val validPinA = Base64.getEncoder().encodeToString(ByteArray(32) { 0x11 })
        val validPinB = Base64.getEncoder().encodeToString(ByteArray(32) { 0x22 })

        val signedManifest = AppArmorXPolicySigner.signPinManifest(
            privateKeyPkcs8Base64 = kp.privateKeyPkcs8Base64,
            sequence = 7L,
            issuedAtEpochSec = issuedAt,
            expiresAtEpochSec = issuedAt + 86_400L * 47L,
            rules = listOf(PinRule(hostPattern = "api.apparmorx.com", spkiSha256Pins = listOf(validPinA, validPinB))),
        )
        val manifestResult = DefaultSignedManifestVerifier.verifyPinManifest(
            signedEnvelopeBytes = signedManifest,
            ed25519PublicKeyDerBase64 = kp.publicKeyDerBase64,
            minimumSequence = 1L,
            nowEpochSec = issuedAt + 10L,
        )
        val verifiedManifest = assertIs<ManifestVerificationResult.Verified<*>>(manifestResult)
        assertTrue(verifiedManifest.value.toString().contains("api.apparmorx.com"))

        val signedPolicy = AppArmorXPolicySigner.signThreatPolicy(
            privateKeyPkcs8Base64 = kp.privateKeyPkcs8Base64,
            sequence = 42L,
            issuedAtEpochSec = issuedAt,
            expiresAtEpochSec = issuedAt + 86_400L * 7L,
            markers = listOf("frida-agent", "liblsposed"),
        )
        val verifiedPolicy = SignedPolicy.verify(
            envelope = signedPolicy,
            publicKey = kp.publicKeyDerBase64,
            minimumSequence = 10L,
            now = issuedAt + 10L,
        )
        assertEquals(42L, verifiedPolicy.sequence)
        assertEquals(listOf("frida-agent", "liblsposed"), verifiedPolicy.markers)
    }

    @Test
    fun jdbcAppAttestKeyRegistryRetriesConcurrentInsertRaceWithoutFailing() = runTest {
        val storage = linkedMapOf<String, Array<Any>>()
        val forceNextInsertRace = AtomicInteger(1)
        val ds = createRacingJdbcDataSource(storage, forceNextInsertRace)
        val registry = JdbcAppAttestKeyRegistry(ds, tableName = "race_keys")
        val ecKp = generateEcP256()

        // First UPDATE sees 0 rows -> tries INSERT -> simulated concurrent SQLException -> retries UPDATE cleanly
        registry.register(RegisteredAppleAttestKey("race-key-1", ecKp.public, signCount = 5L, isDevelopmentEnvironment = false))
        val stored = registry.get("race-key-1")
        assertEquals(5L, stored?.signCount)
        assertEquals(false, stored?.isDevelopmentEnvironment)
    }

    @Test
    fun liveHttpsServerVerifiesPinnedClientAttestationRejectsReplayAndIngestsOtlpTelemetry() = runTest {
        val nowSec = 1_750_000_000L
        val policyKp = AppArmorXPolicySigner.generateEd25519KeyPair()

        // TLS root CA + leaf cert for localhost/127.0.0.1
        val tlsRootKp = generateEcP256()
        val tlsLeafKp = generateEcP256()
        val tlsRootDer = buildX509Certificate("AppArmorX E2E Root", "AppArmorX E2E Root", tlsRootKp.public, tlsRootKp.private, BigInteger.ONE, isCa = true)
        val sanExt = derSequence(
            byteArrayOf(0x82.toByte(), 9) + "localhost".encodeToByteArray(),
            byteArrayOf(0x87.toByte(), 4, 127, 0, 0, 1),
        )
        val tlsLeafDer = buildX509Certificate(
            subjectCn = "localhost",
            issuerCn = "AppArmorX E2E Root",
            subjectKey = tlsLeafKp.public,
            signingKey = tlsRootKp.private,
            serial = BigInteger.TWO,
            isCa = false,
            extraExtensions = listOf("2.5.29.17" to sanExt),
        )
        val realLeafPin = SpkiExtractor.spkiSha256Base64(tlsLeafDer)!!
        val backupPin = Base64.getEncoder().encodeToString(ByteArray(32) { 0x5A })

        val cf = CertificateFactory.getInstance("X.509")
        val tlsRootCert = cf.generateCertificate(ByteArrayInputStream(tlsRootDer))
        val tlsLeafCert = cf.generateCertificate(ByteArrayInputStream(tlsLeafDer))

        val serverKeyStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setKeyEntry("server", tlsLeafKp.private, CharArray(0), arrayOf(tlsLeafCert, tlsRootCert))
        }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(serverKeyStore, CharArray(0))
        }
        val trustStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("e2e-root", tlsRootCert)
        }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(trustStore)
        }
        val platformTrustManager = tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
        val serverSslContext = SSLContext.getInstance("TLS").apply {
            init(kmf.keyManagers, null, null)
        }
        val clientSslContext = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(platformTrustManager), null)
        }

        // Key Attestation PKI + HTTP Verifier
        val attestRootKp = generateEcP256()
        val attestLeafKp = generateEcP256()
        val attestRootDer = buildX509Certificate("Attest Root CA", "Attest Root CA", attestRootKp.public, attestRootKp.private, BigInteger.ONE, isCa = true)
        val attestRootSha = MessageDigest.getInstance("SHA-256").digest(attestRootDer).joinToString("") { "%02x".format(it) }
        val httpVerifier = AppArmorXHttpVerifier(
            AppArmorXRequestVerifier(
                bindingVerifier = RequestBindingVerifier(
                    replayCache = InMemoryNonceReplayCache(clockEpochSec = { nowSec }),
                    clockEpochSec = { nowSec },
                ),
                androidKeyAttestationVerifier = AndroidKeyAttestationVerifier(
                    trustedRootCertSha256Hex = setOf(attestRootSha),
                    requireTrustedRoot = true,
                    requireHardwareSecurityLevel = true,
                    requireVerifiedBoot = true,
                    requireLockedBootloader = true,
                ),
            ),
        )

        val ingestedOtlp = CopyOnWriteArrayList<OtlpIngestOutcome>()
        val hmacSecret = "e2e-otlp-hmac-secret"
        val server = HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.httpsConfigurator = HttpsConfigurator(serverSslContext)
        server.createContext("/v1/pay") { exchange ->
            val bodyBytes = exchange.requestBody.readAllBytes()
            val verdict = httpVerifier.handleJdkExchangeBlocking(exchange, bodyBytes = bodyBytes, sendRejectionResponse = true)
            if (verdict.allowed) {
                val payload = verdict.jsonBody.encodeToByteArray()
                exchange.responseHeaders.set("Content-Type", "application/json")
                exchange.sendResponseHeaders(verdict.httpStatus, payload.size.toLong())
                exchange.responseBody.use { it.write(payload) }
            }
        }
        server.createContext("/v1/logs") { exchange ->
            val bodyBytes = exchange.requestBody.readAllBytes()
            val sigHeader = exchange.requestHeaders.getFirst(HmacTelemetryVerifier.SIGNATURE_HEADER)
            val outcome = OtlpTelemetryVerifier.verifyAndParse(
                bodyBytes = bodyBytes,
                hmacSecret = hmacSecret,
                signatureHeader = sigHeader,
            )
            ingestedOtlp += outcome
            val status = if (outcome is OtlpIngestOutcome.Accepted) 200 else 401
            val resp = status.toString().encodeToByteArray()
            exchange.sendResponseHeaders(status, resp.size.toLong())
            exchange.responseBody.use { it.write(resp) }
        }
        server.start()

        try {
            val port = server.address.port
            val signedManifest = AppArmorXPolicySigner.signPinManifest(
                privateKeyPkcs8Base64 = policyKp.privateKeyPkcs8Base64,
                sequence = 10L,
                issuedAtEpochSec = nowSec - 60L,
                expiresAtEpochSec = nowSec + 86_400L * 30L,
                rules = listOf(PinRule(hostPattern = "127.0.0.1", spkiSha256Pins = listOf(realLeafPin, backupPin), includeSubdomains = false)),
            )

            val liveAttestationProvider = object : AttestationProvider {
                override val platformId: String = AttestationHeaders.PLATFORM_ANDROID_KEY_ATTEST
                override suspend fun attestRequest(context: CanonicalRequestBinding): AttestationResult {
                    val extDer = buildAndroidKeyAttestationExtensionDer(
                        securityLevel = 2,
                        challenge = context.clientDataHash,
                        deviceLocked = true,
                        verifiedBootState = 0,
                    )
                    val leafDer = buildX509Certificate(
                        subjectCn = "E2E Client Key",
                        issuerCn = "Attest Root CA",
                        subjectKey = attestLeafKp.public,
                        signingKey = attestRootKp.private,
                        serial = BigInteger.TEN,
                        isCa = false,
                        extraExtensions = listOf(AndroidKeyAttestationVerifier.OID_ANDROID_KEY_ATTESTATION to extDer),
                    )
                    val sig = Signature.getInstance("SHA256withECDSA").run {
                        initSign(attestLeafKp.private)
                        update(context.canonicalString.encodeToByteArray())
                        sign()
                    }
                    val b64 = Base64.getUrlEncoder().withoutPadding()
                    val envelope = "${b64.encodeToString(leafDer)}.${b64.encodeToString(attestRootDer)}~${b64.encodeToString(sig)}"
                    return AttestationResult.Success(platformId, envelope, "ka-e2e", context)
                }
            }

            val detector = object : PostureDetector {
                override val id: String = "e2e-detector"
                override fun detect(): List<EvidenceItem> = listOf(
                    EvidenceItem("native-engine", status = Status.CLEAR, timestampEpochMs = nowSec * 1000L),
                    EvidenceItem("native-hook-trampoline", status = Status.DETECTED, timestampEpochMs = nowSec * 1000L),
                )
            }

            val delegateTransport = JvmHttpTelemetryTransport(
                clockMs = { nowSec * 1000L },
                sslSocketFactory = clientSslContext.socketFactory,
            )
            val transportErrors = CopyOnWriteArrayList<Throwable>()

            val client = AppArmorX.jvm {
                ed25519PublicKey = policyKp.publicKeyDerBase64
                bundledSignedManifestBytes = signedManifest
                customAttestationProvider = liveAttestationProvider
                additionalDetectors = listOf(detector)
                raspConfig = RaspConfig(requiredChecks = setOf("native-engine"))
                telemetryEndpoint = "https://127.0.0.1:$port/v1/logs"
                telemetryHmacKey = hmacSecret
                telemetryServiceName = "e2e-jvm-app"
                telemetryApplicationId = "com.apparmorx.e2e"
                customTelemetryTransport = com.apparmorx.telemetry.TelemetryTransport { url, jsonBody, hmacKey, headers ->
                    try {
                        delegateTransport.sendHttpsPost(url, jsonBody, hmacKey, headers)
                    } catch (t: Throwable) {
                        transportErrors += t
                        throw t
                    }
                }
                clockMillis = { nowSec * 1000L }
            }

            val evaluations = mutableListOf<PinEvaluationResult>()
            val pinnedEngine = AppArmorXHttpEngine.createWithDelegate(
                delegate = platformTrustManager,
                store = client.pinManifestStore,
                failureMode = PinFailureMode.FAIL_CLOSED,
                clockEpochSec = { nowSec },
                onEvaluation = { evaluations += it },
            )
            val httpClient = client.createHttpClient(engineOverride = pinnedEngine)

            // 1. Live pinned + attested POST succeeds with 200 VERIFIED
            val payResp = httpClient.post("https://127.0.0.1:$port/v1/pay") {
                setBody("{\"amount\":500}")
            }
            val bodyText = payResp.bodyAsText()
            assertEquals(200, payResp.status.value, "Unexpected rejection: $bodyText")
            assertTrue(bodyText.contains("\"status\":\"VERIFIED\""), "Unexpected body: $bodyText")
            assertIs<PinEvaluationResult.Matched>(evaluations.last())

            // 2. Replaying identical attestation headers fails with 403 replayed-nonce
            val capturedAttest = liveAttestationProvider.attestRequest(
                com.apparmorx.attest.RequestBinding.compute("POST", "/v1/pay", nowSec, "22222222-3333-4444-8555-666666666666", "{\"amount\":1}".encodeToByteArray()),
            ) as AttestationResult.Success
            val firstPlay = httpClient.post("https://127.0.0.1:$port/v1/pay") {
                setBody("{\"amount\":1}")
                headers {
                    capturedAttest.toHeaders().forEach { (k, v) -> set(k, v) }
                }
            }
            // Note: AppArmorXAttestation overwrites headers with a fresh nonce on Ktor requests;
            // test direct replay against server using a raw HttpClient.
            assertEquals(200, firstPlay.status.value)

            val jdkClient = java.net.http.HttpClient.newBuilder().sslContext(clientSslContext).build()
            val replayBinding = com.apparmorx.attest.RequestBinding.compute("POST", "/v1/pay", nowSec, "33333333-3333-4444-8555-666666666666", "{\"amount\":2}".encodeToByteArray())
            val replayHeaders = (liveAttestationProvider.attestRequest(replayBinding) as AttestationResult.Success).toHeaders()
            val reqBuilder = java.net.http.HttpRequest.newBuilder(java.net.URI("https://127.0.0.1:$port/v1/pay"))
                .POST(java.net.http.HttpRequest.BodyPublishers.ofString("{\"amount\":2}"))
            replayHeaders.forEach { (k, v) -> reqBuilder.header(k, v) }
            assertEquals(200, jdkClient.send(reqBuilder.build(), java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode())
            assertEquals(403, jdkClient.send(reqBuilder.build(), java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode())

            // 3. Mismatched pin fails TLS handshake closed
            val wrongKp = AppArmorXPolicySigner.generateEd25519KeyPair()
            val badPinA = Base64.getEncoder().encodeToString(ByteArray(32) { 0x6A })
            val badPinB = Base64.getEncoder().encodeToString(ByteArray(32) { 0x6B })
            val wrongPinClient = AppArmorX.jvm {
                ed25519PublicKey = wrongKp.publicKeyDerBase64
                bundledSignedManifestBytes = AppArmorXPolicySigner.signPinManifest(
                    privateKeyPkcs8Base64 = wrongKp.privateKeyPkcs8Base64,
                    sequence = 1L,
                    issuedAtEpochSec = nowSec - 60L,
                    expiresAtEpochSec = nowSec + 86_400L,
                    rules = listOf(PinRule("127.0.0.1", listOf(badPinA, badPinB), includeSubdomains = false)),
                )
                clockMillis = { nowSec * 1000L }
            }
            val wrongHttp = wrongPinClient.createHttpClient(
                engineOverride = AppArmorXHttpEngine.createWithDelegate(
                    delegate = platformTrustManager,
                    store = wrongPinClient.pinManifestStore,
                    failureMode = PinFailureMode.FAIL_CLOSED,
                    clockEpochSec = { nowSec },
                ),
            )
            assertFails {
                wrongHttp.post("https://127.0.0.1:$port/v1/pay") { setBody("{}") }
            }
            wrongHttp.close()
            wrongPinClient.close()

            // 4. Live OTLP telemetry dispatch over HTTPS with HMAC verification
            val posture = client.scan()
            assertEquals(ProtectionState.RESTRICTED, posture.state)
            client.flushTelemetry()
            assertEquals(1, ingestedOtlp.size, "Transport errors: ${transportErrors.map { it.stackTraceToString() }}")
            val accepted = assertIs<OtlpIngestOutcome.Accepted>(ingestedOtlp.first())
            assertEquals("e2e-jvm-app", accepted.records.first().serviceName)
            assertEquals("com.apparmorx.e2e", accepted.records.first().applicationId)
            assertTrue(accepted.records.first().detectedChecks.contains("native-hook-trampoline"))
            assertEquals(0, client.telemetryQueue.size())

            // 5. Tampered HMAC signature on /v1/logs is rejected with 401
            val badTransportReq = java.net.http.HttpRequest.newBuilder(java.net.URI("https://127.0.0.1:$port/v1/logs"))
                .header(TelemetryHeaders.TIMESTAMP, nowSec.toString())
                .header(TelemetryHeaders.SIGNATURE, "sha256=0000")
                .POST(java.net.http.HttpRequest.BodyPublishers.ofString("{}"))
                .build()
            assertEquals(401, jdkClient.send(badTransportReq, java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode())

            httpClient.close()
            client.close()
        } finally {
            server.stop(0)
        }
    }

    private fun createRacingJdbcDataSource(
        keys: MutableMap<String, Array<Any>>,
        forceRaceCount: AtomicInteger,
    ): DataSource {
        val dsProxy = java.lang.reflect.Proxy.newProxyInstance(
            DataSource::class.java.classLoader,
            arrayOf(DataSource::class.java),
        ) { _, method, _ ->
            if (method.name == "getConnection") createRacingConnection(keys, forceRaceCount) else null
        }
        return dsProxy as DataSource
    }

    private fun createRacingConnection(
        keys: MutableMap<String, Array<Any>>,
        forceRaceCount: AtomicInteger,
    ): Connection {
        val conn = java.lang.reflect.Proxy.newProxyInstance(
            Connection::class.java.classLoader,
            arrayOf(Connection::class.java),
        ) { _, method, args ->
            when (method.name) {
                "close" -> Unit
                "prepareStatement" -> createRacingStatement(args[0] as String, keys, forceRaceCount)
                else -> null
            }
        }
        return conn as Connection
    }

    private fun createRacingStatement(
        sql: String,
        keys: MutableMap<String, Array<Any>>,
        forceRaceCount: AtomicInteger,
    ): PreparedStatement {
        val params = mutableMapOf<Int, Any>()
        val stmt = java.lang.reflect.Proxy.newProxyInstance(
            PreparedStatement::class.java.classLoader,
            arrayOf(PreparedStatement::class.java),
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
                    sql.startsWith("UPDATE") -> {
                        val keyId = params[4] as String
                        if (keys.containsKey(keyId)) {
                            keys[keyId] = arrayOf(params[1]!!, params[2]!!, params[3]!!)
                            1
                        } else {
                            0
                        }
                    }
                    sql.startsWith("INSERT INTO") -> {
                        val keyId = params[1] as String
                        if (forceRaceCount.getAndDecrement() > 0) {
                            keys[keyId] = arrayOf(params[2]!!, params[3]!!, params[4]!!)
                            throw SQLException("duplicate primary key during concurrent registration")
                        }
                        keys[keyId] = arrayOf(params[2]!!, params[3]!!, params[4]!!)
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
                    ) { _, rsMethod, _ ->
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
        return stmt as PreparedStatement
    }

    private fun generateEcP256(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private fun buildX509Certificate(
        subjectCn: String,
        issuerCn: String,
        subjectKey: PublicKey,
        signingKey: PrivateKey,
        serial: BigInteger,
        isCa: Boolean,
        extraExtensions: List<Pair<String, ByteArray>> = emptyList(),
    ): ByteArray {
        val version = derContextExplicit(0, derInteger(BigInteger.valueOf(2)))
        val serialDer = derInteger(serial)
        val sigAlg = derSequence(derOid("1.2.840.10045.4.3.2"))
        val issuer = derName(issuerCn)
        val validity = derSequence(derUtcTime("250101000000Z"), derUtcTime("350101000000Z"))
        val subject = derName(subjectCn)
        val spki = subjectKey.encoded

        val extensions = mutableListOf<ByteArray>()
        val basicConstraints = if (isCa) derSequence(byteArrayOf(0x01, 0x01, 0xFF.toByte())) else derSequence()
        extensions += derSequence(derOid("2.5.29.19"), derOctetString(basicConstraints))
        for ((oid, value) in extraExtensions) {
            extensions += derSequence(derOid(oid), derOctetString(value))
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

    private fun derName(cn: String): ByteArray =
        derSequence(derTlv(0x31, derSequence(derOid("2.5.4.3"), derTlv(0x0C, cn.encodeToByteArray()))))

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
        header.write(0xBF)
        val b1 = (tagNum ushr 7) and 0x7F
        val b2 = tagNum and 0x7F
        if (b1 > 0) header.write(b1 or 0x80)
        header.write(b2)
        header.write(encodeDerLength(inner.size))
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
}
