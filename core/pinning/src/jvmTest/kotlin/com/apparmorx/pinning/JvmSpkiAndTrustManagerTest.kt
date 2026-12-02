package com.apparmorx.pinning

import com.apparmorx.policy.PinManifest
import com.apparmorx.policy.PinRule
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import java.io.File
import java.net.InetSocketAddress
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Base64
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class JvmSpkiAndTrustManagerTest {
    private lateinit var tempDir: File
    private lateinit var server: HttpsServer
    private lateinit var baseTrustManager: X509TrustManager
    private lateinit var serverCert: X509Certificate
    private lateinit var serverSpkiPin: String
    private val port: Int get() = server.address.port

    @BeforeTest
    fun setUp() {
        tempDir = kotlin.io.path.createTempDirectory("apparmorx-pin-test").toFile()
        val keystore = File(tempDir, "server.p12")
        val pw = "changeit"
        val keytool = File(System.getProperty("java.home"), "bin/keytool").path
        val proc = ProcessBuilder(
            keytool, "-genkeypair",
            "-keystore", keystore.path,
            "-storetype", "PKCS12",
            "-alias", "srv",
            "-keyalg", "EC",
            "-groupname", "secp256r1",
            "-validity", "2",
            "-dname", "CN=localhost",
            "-ext", "san=dns:localhost",
            "-storepass", pw,
            "-keypass", pw,
        ).redirectErrorStream(true).start()
        assertEquals(0, proc.waitFor(), proc.inputStream.readBytes().decodeToString())

        val ks = KeyStore.getInstance("PKCS12").apply {
            keystore.inputStream().use { load(it, pw.toCharArray()) }
        }
        serverCert = ks.getCertificate("srv") as X509Certificate
        serverSpkiPin = Base64.getEncoder().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(serverCert.publicKey.encoded),
        )

        val kmf = KeyManagerFactory.getInstance("SunX509").apply { init(ks, pw.toCharArray()) }
        val tmf = TrustManagerFactory.getInstance("PKIX").apply { init(ks) }
        baseTrustManager = tmf.trustManagers.filterIsInstance<X509TrustManager>().first()

        val serverCtx = SSLContext.getInstance("TLS").apply {
            init(kmf.keyManagers, tmf.trustManagers, null)
        }
        server = HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            httpsConfigurator = HttpsConfigurator(serverCtx)
            createContext("/ok") { ex ->
                val body = "pinned-ok".toByteArray()
                ex.sendResponseHeaders(200, body.size.toLong())
                ex.responseBody.use { it.write(body) }
            }
            start()
        }
    }

    @AfterTest
    fun tearDown() {
        server.stop(0)
        tempDir.deleteRecursively()
    }

    @Test
    fun pureKotlinSpkiExtractorMatchesJcaPublicKeyEncodedAcrossEcAndRsaCerts() {
        assertEquals(serverSpkiPin, SpkiExtractor.spkiSha256Base64(serverCert.encoded))

        // Also test RSA-2048 X.509 certificate
        val rsaStore = File(tempDir, "rsa.p12")
        val keytool = File(System.getProperty("java.home"), "bin/keytool").path
        val proc = ProcessBuilder(
            keytool, "-genkeypair",
            "-keystore", rsaStore.path,
            "-storetype", "PKCS12",
            "-alias", "rsa",
            "-keyalg", "RSA",
            "-keysize", "2048",
            "-validity", "2",
            "-dname", "CN=rsa.local",
            "-storepass", "changeit",
            "-keypass", "changeit",
        ).redirectErrorStream(true).start()
        assertEquals(0, proc.waitFor())
        val ks = KeyStore.getInstance("PKCS12").apply {
            rsaStore.inputStream().use { load(it, "changeit".toCharArray()) }
        }
        val rsaCert = ks.getCertificate("rsa") as X509Certificate
        val expectedRsaPin = Base64.getEncoder().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(rsaCert.publicKey.encoded),
        )
        assertEquals(expectedRsaPin, SpkiExtractor.spkiSha256Base64(rsaCert.encoded))
    }

    @Test
    fun pinningTrustManagerAllowsValidPinAndBlocksMitmInFailClosedMode() {
        val now = 1_700_000_100L
        val backupPin = Base64.getEncoder().encodeToString(ByteArray(32) { 0x11 })
        val wrongPin = Base64.getEncoder().encodeToString(ByteArray(32) { 0x22 })

        val validManifest = PinManifest(
            sequence = 1L,
            issuedAtEpochSec = 1_700_000_000L,
            expiresAtEpochSec = 1_704_000_000L,
            rules = listOf(PinRule("localhost", listOf(serverSpkiPin, backupPin), includeSubdomains = false)),
        )
        val validStore = PinManifestStore(publicKeyDerBase64 = "", initialManifest = validManifest)
        val goodTm = AppArmorXPinningTrustManager(
            delegate = baseTrustManager,
            manifestProvider = { validStore.currentManifest() },
            failureMode = PinFailureMode.FAIL_CLOSED,
            clockEpochSec = { now },
        )
        val goodCtx = SSLContext.getInstance("TLS").apply { init(null, arrayOf(goodTm), null) }
        val okConn = (java.net.URI("https://localhost:$port/ok").toURL().openConnection() as HttpsURLConnection).apply {
            sslSocketFactory = goodCtx.socketFactory
        }
        assertEquals(200, okConn.responseCode)
        assertEquals("pinned-ok", okConn.inputStream.readBytes().decodeToString())
        okConn.disconnect()

        // Mismatched pin in FAIL_CLOSED fails handshake
        val wrongManifest = PinManifest(
            sequence = 2L,
            issuedAtEpochSec = 1_700_000_000L,
            expiresAtEpochSec = 1_704_000_000L,
            rules = listOf(PinRule("localhost", listOf(wrongPin, backupPin), includeSubdomains = false)),
        )
        val violations = mutableListOf<PinEvaluationResult>()
        val badTm = AppArmorXPinningTrustManager(
            delegate = baseTrustManager,
            manifestProvider = { wrongManifest },
            failureMode = PinFailureMode.FAIL_CLOSED,
            clockEpochSec = { now },
            onEvaluation = { violations += it },
        )
        val badCtx = SSLContext.getInstance("TLS").apply { init(null, arrayOf(badTm), null) }
        assertFailsWith<SSLHandshakeException> {
            val badConn = (java.net.URI("https://localhost:$port/ok").toURL().openConnection() as HttpsURLConnection).apply {
                sslSocketFactory = badCtx.socketFactory
            }
            badConn.responseCode
        }
        assertTrue(violations.any { it is PinEvaluationResult.Mismatch && it.enforced })

        // REPORT_ONLY allows connection while reporting mismatch
        val reportViolations = mutableListOf<PinEvaluationResult>()
        val reportTm = AppArmorXPinningTrustManager(
            delegate = baseTrustManager,
            manifestProvider = { wrongManifest },
            failureMode = PinFailureMode.REPORT_ONLY,
            clockEpochSec = { now },
            onEvaluation = { reportViolations += it },
        )
        val reportCtx = SSLContext.getInstance("TLS").apply { init(null, arrayOf(reportTm), null) }
        val reportConn = (java.net.URI("https://localhost:$port/ok").toURL().openConnection() as HttpsURLConnection).apply {
            sslSocketFactory = reportCtx.socketFactory
        }
        assertEquals(200, reportConn.responseCode)
        reportConn.disconnect()
        assertTrue(reportViolations.any { it is PinEvaluationResult.Mismatch && !it.enforced })

        // Direct checkServerTrusted with empty chain rejects
        assertFailsWith<CertificateException> {
            goodTm.checkServerTrusted(emptyArray(), "ECDHE_ECDSA", "localhost")
        }
    }
}
