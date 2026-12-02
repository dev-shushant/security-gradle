package com.apparmorx.pinning.ktor

import com.apparmorx.pinning.PinEvaluationResult
import com.apparmorx.pinning.PinFailureMode
import com.apparmorx.pinning.PinManifestStore
import com.apparmorx.policy.CryptoPrimitives
import com.apparmorx.policy.PinManifest
import com.apparmorx.policy.PinRule
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.runBlocking
import java.io.File
import java.net.InetSocketAddress
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.Base64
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

class OkHttpPinningEngineTest {
    private lateinit var tempDir: File
    private lateinit var server: HttpsServer
    private lateinit var baseTrustManager: X509TrustManager
    private lateinit var serverSpkiPin: String
    private val port: Int get() = server.address.port

    @BeforeTest
    fun setUp() {
        tempDir = kotlin.io.path.createTempDirectory("apparmorx-ktor-pin").toFile()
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
        val serverCert = ks.getCertificate("srv") as X509Certificate
        serverSpkiPin = Base64.getEncoder().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(serverCert.publicKey.encoded),
        )
        val kmf = KeyManagerFactory.getInstance("SunX509").apply { init(ks, pw.toCharArray()) }
        val tmf = TrustManagerFactory.getInstance("PKIX").apply { init(ks) }
        baseTrustManager = tmf.trustManagers.filterIsInstance<X509TrustManager>().first()

        val serverCtx = SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, tmf.trustManagers, null) }
        server = HttpsServer.create(InetSocketAddress(0), 0).apply {
            httpsConfigurator = HttpsConfigurator(serverCtx)
            createContext("/ok") { ex ->
                val body = "ktor-pinned-ok".toByteArray()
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
    fun okhttpKtorEngineAllowsMatchingPinAndBlocksMitmInFailClosed() = runBlocking {
        val backup = Base64.getEncoder().encodeToString(CryptoPrimitives.sha256("backup".encodeToByteArray()))
        val wrong = Base64.getEncoder().encodeToString(CryptoPrimitives.sha256("wrong".encodeToByteArray()))
        val now = 1_700_005_000L

        val validManifest = PinManifest(
            sequence = 1L,
            issuedAtEpochSec = 1_700_000_000L,
            expiresAtEpochSec = 1_704_000_000L,
            rules = listOf(PinRule("localhost", listOf(serverSpkiPin, backup), includeSubdomains = false)),
        )
        val goodStore = PinManifestStore("unused", initialManifest = validManifest)
        val goodClient = HttpClient(
            AppArmorXHttpEngine.createWithDelegate(
                delegate = baseTrustManager,
                store = goodStore,
                failureMode = PinFailureMode.FAIL_CLOSED,
                clockEpochSec = { now },
            ),
        )
        val res = goodClient.get("https://localhost:$port/ok")
        assertEquals(HttpStatusCode.OK, res.status)
        assertEquals("ktor-pinned-ok", res.bodyAsText())
        goodClient.close()

        val wrongManifest = PinManifest(
            sequence = 2L,
            issuedAtEpochSec = 1_700_000_000L,
            expiresAtEpochSec = 1_704_000_000L,
            rules = listOf(PinRule("localhost", listOf(wrong, backup), includeSubdomains = false)),
        )
        val wrongStore = PinManifestStore("unused", initialManifest = wrongManifest)
        val observations = mutableListOf<PinEvaluationResult>()
        val badClient = HttpClient(
            AppArmorXHttpEngine.createWithDelegate(
                delegate = baseTrustManager,
                store = wrongStore,
                failureMode = PinFailureMode.FAIL_CLOSED,
                clockEpochSec = { now },
                onEvaluation = { observations += it },
            ),
        )
        assertFailsWith<SSLHandshakeException> {
            badClient.get("https://localhost:$port/ok")
        }
        assertTrue(observations.any { it is PinEvaluationResult.Mismatch && it.enforced })
        badClient.close()
    }

    @Test
    fun okhttpKtorEngineSupportsHardwareStyleClientIdentityForMtls() = runBlocking {
        val clientKeystoreFile = File(tempDir, "client.p12")
        val pw = "changeit"
        val keytool = File(System.getProperty("java.home"), "bin/keytool").path
        val proc = ProcessBuilder(
            keytool, "-genkeypair",
            "-keystore", clientKeystoreFile.path,
            "-storetype", "PKCS12",
            "-alias", "cli",
            "-keyalg", "EC",
            "-groupname", "secp256r1",
            "-validity", "2",
            "-dname", "CN=client",
            "-storepass", pw,
            "-keypass", pw,
        ).redirectErrorStream(true).start()
        assertEquals(0, proc.waitFor(), proc.inputStream.readBytes().decodeToString())

        val clientKs = KeyStore.getInstance("PKCS12").apply {
            clientKeystoreFile.inputStream().use { load(it, pw.toCharArray()) }
        }
        val srvKs = KeyStore.getInstance("PKCS12").apply {
            File(tempDir, "server.p12").inputStream().use { load(it, pw.toCharArray()) }
        }
        // Server trusts client certificate
        val trustBoth = KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setCertificateEntry("srv", srvKs.getCertificate("srv"))
            setCertificateEntry("cli", clientKs.getCertificate("cli"))
        }
        val srvKmf = KeyManagerFactory.getInstance("SunX509").apply { init(srvKs, pw.toCharArray()) }
        val srvTmf = TrustManagerFactory.getInstance("PKIX").apply { init(trustBoth) }
        val mtlsCtx = SSLContext.getInstance("TLS").apply { init(srvKmf.keyManagers, srvTmf.trustManagers, null) }
        val mtlsServer = HttpsServer.create(InetSocketAddress(0), 0).apply {
            httpsConfigurator = object : HttpsConfigurator(mtlsCtx) {
                override fun configure(params: com.sun.net.httpserver.HttpsParameters) {
                    val engine = mtlsCtx.createSSLEngine()
                    params.needClientAuth = true
                    params.cipherSuites = engine.enabledCipherSuites
                    params.protocols = engine.enabledProtocols
                    params.setSSLParameters(mtlsCtx.defaultSSLParameters.apply { needClientAuth = true })
                }
            }
            createContext("/mtls") { ex ->
                val body = "mtls-ok".toByteArray()
                ex.sendResponseHeaders(200, body.size.toLong())
                ex.responseBody.use { it.write(body) }
            }
            start()
        }
        try {
            val backup = Base64.getEncoder().encodeToString(CryptoPrimitives.sha256("backup".encodeToByteArray()))
            val now = 1_700_005_000L
            val store = PinManifestStore(
                "unused",
                initialManifest = PinManifest(
                    sequence = 1L,
                    issuedAtEpochSec = 1_700_000_000L,
                    expiresAtEpochSec = 1_704_000_000L,
                    rules = listOf(PinRule("localhost", listOf(serverSpkiPin, backup), includeSubdomains = false)),
                ),
            )
            val mtlsPort = mtlsServer.address.port

            val withoutClientCert = HttpClient(
                AppArmorXHttpEngine.createWithDelegate(
                    delegate = baseTrustManager,
                    store = store,
                    clockEpochSec = { now },
                ),
            )
            assertFailsWith<Exception> {
                withoutClientCert.get("https://localhost:$mtlsPort/mtls")
            }
            withoutClientCert.close()

            val withClientCert = HttpClient(
                AppArmorXHttpEngine.createWithDelegate(
                    delegate = baseTrustManager,
                    store = store,
                    clockEpochSec = { now },
                    clientIdentityAlias = "cli",
                    clientKeyStoreProvider = { clientKs },
                    clientKeyPassword = pw.toCharArray(),
                ),
            )
            val ok = withClientCert.get("https://localhost:$mtlsPort/mtls")
            assertEquals(HttpStatusCode.OK, ok.status)
            assertEquals("mtls-ok", ok.bodyAsText())
            withClientCert.close()
        } finally {
            mtlsServer.stop(0)
        }
    }
}
