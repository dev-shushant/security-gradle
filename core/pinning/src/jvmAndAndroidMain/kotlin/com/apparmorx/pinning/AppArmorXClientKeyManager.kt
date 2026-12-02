package com.apparmorx.pinning

import java.net.Socket
import java.security.KeyStore
import java.security.Principal
import java.security.PrivateKey
import java.security.cert.X509Certificate
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509ExtendedKeyManager

/**
 * Hardware-friendly [X509ExtendedKeyManager] resolving an mTLS client certificate & private key
 * by alias from `AndroidKeyStore` (keeping private keys trapped inside StrongBox/TEE) or an
 * explicit [KeyStore].
 */
public class AppArmorXClientKeyManager(
    private val alias: String,
    private val keyStoreProvider: () -> KeyStore = { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } },
    private val keyPassword: CharArray? = null,
) : X509ExtendedKeyManager() {

    private fun resolveEntry(): KeyStore.PrivateKeyEntry? = try {
        val ks = keyStoreProvider()
        val protection = keyPassword?.let { KeyStore.PasswordProtection(it) }
        ks.getEntry(alias, protection) as? KeyStore.PrivateKeyEntry
    } catch (_: Exception) {
        null
    }

    override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? {
        val entry = resolveEntry() ?: return null
        val cert = entry.certificate as? X509Certificate ?: return null
        if (issuers != null && issuers.isNotEmpty()) {
            val issuerMatch = issuers.any { it == cert.issuerX500Principal }
            if (!issuerMatch) return null
        }
        return arrayOf(alias)
    }

    override fun chooseClientAlias(
        keyType: Array<out String>?,
        issuers: Array<out Principal>?,
        socket: Socket?,
    ): String? = if (resolveEntry() != null) alias else null

    override fun chooseEngineClientAlias(
        keyType: Array<out String>?,
        issuers: Array<out Principal>?,
        engine: SSLEngine?,
    ): String? = if (resolveEntry() != null) alias else null

    override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? = null

    override fun chooseServerAlias(keyType: String?, issuers: Array<out Principal>?, socket: Socket?): String? = null

    override fun getCertificateChain(requestedAlias: String?): Array<X509Certificate>? {
        if (requestedAlias != alias) return null
        val entry = resolveEntry() ?: return null
        return entry.certificateChain.mapNotNull { it as? X509Certificate }.toTypedArray()
    }

    override fun getPrivateKey(requestedAlias: String?): PrivateKey? {
        if (requestedAlias != alias) return null
        return resolveEntry()?.privateKey
    }
}
