package com.apparmorx.verifier

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.security.KeyFactory
import java.security.spec.X509EncodedKeySpec
import java.sql.SQLException
import java.util.Base64
import javax.sql.DataSource

/**
 * Multi-instance JDBC [NonceReplayCache] backed by any standard relational [DataSource]
 * (PostgreSQL, MySQL, MariaDB, H2, SQLite) using `java.sql` with zero extra dependencies.
 */
public class JdbcNonceReplayCache(
    private val dataSource: DataSource,
    private val tableName: String = "apparmorx_nonces",
    private val clockEpochSec: () -> Long = { System.currentTimeMillis() / 1000L },
) : NonceReplayCache {
    init {
        require(TABLE_NAME_PATTERN.matches(tableName)) { "Invalid SQL identifier: $tableName" }
    }

    public fun schemaSql(): String =
        "CREATE TABLE IF NOT EXISTS $tableName (nonce VARCHAR(128) PRIMARY KEY, expires_at BIGINT NOT NULL)"

    override suspend fun markIfUnused(nonce: String, ttlSeconds: Long): Boolean = withContext(Dispatchers.IO) {
        val now = clockEpochSec()
        val expiresAt = now + ttlSeconds
        dataSource.connection.use { conn ->
            conn.prepareStatement("DELETE FROM $tableName WHERE nonce = ? AND expires_at < ?").use { del ->
                del.setString(1, nonce)
                del.setLong(2, now)
                del.executeUpdate()
            }
            try {
                conn.prepareStatement("INSERT INTO $tableName (nonce, expires_at) VALUES (?, ?)").use { ins ->
                    ins.setString(1, nonce)
                    ins.setLong(2, expiresAt)
                    ins.executeUpdate() == 1
                }
            } catch (_: SQLException) {
                false
            }
        }
    }

    private companion object {
        val TABLE_NAME_PATTERN = Regex("^[a-zA-Z0-9_]+$")
    }
}

/**
 * Multi-instance JDBC [AppAttestKeyRegistry] backed by any [DataSource], enforcing atomic monotonic
 * `sign_count` increments across load-balanced application servers.
 */
public class JdbcAppAttestKeyRegistry(
    private val dataSource: DataSource,
    private val tableName: String = "apparmorx_apple_attest_keys",
) : AppAttestKeyRegistry {
    init {
        require(TABLE_NAME_PATTERN.matches(tableName)) { "Invalid SQL identifier: $tableName" }
    }

    public fun schemaSql(): String =
        "CREATE TABLE IF NOT EXISTS $tableName (key_id VARCHAR(256) PRIMARY KEY, public_key_spki_b64 TEXT NOT NULL, sign_count BIGINT NOT NULL, is_dev BOOLEAN NOT NULL)"

    override suspend fun get(keyId: String): RegisteredAppleAttestKey? = withContext(Dispatchers.IO) {
        dataSource.connection.use { conn ->
            conn.prepareStatement("SELECT public_key_spki_b64, sign_count, is_dev FROM $tableName WHERE key_id = ?").use { ps ->
                ps.setString(1, keyId)
                ps.executeQuery().use { rs ->
                    if (!rs.next()) return@withContext null
                    val pubBytes = Base64.getUrlDecoder().decode(rs.getString(1))
                    val pub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(pubBytes))
                    RegisteredAppleAttestKey(
                        keyId = keyId,
                        publicKey = pub,
                        signCount = rs.getLong(2),
                        isDevelopmentEnvironment = rs.getBoolean(3),
                    )
                }
            }
        }
    }

    override suspend fun register(key: RegisteredAppleAttestKey): Unit = withContext(Dispatchers.IO) {
        val encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(key.publicKey.encoded)
        dataSource.connection.use { conn ->
            val updated = conn.prepareStatement(
                "UPDATE $tableName SET public_key_spki_b64 = ?, sign_count = ?, is_dev = ? WHERE key_id = ?",
            ).use { upd ->
                upd.setString(1, encoded)
                upd.setLong(2, key.signCount)
                upd.setBoolean(3, key.isDevelopmentEnvironment)
                upd.setString(4, key.keyId)
                upd.executeUpdate()
            }
            if (updated == 0) {
                try {
                    conn.prepareStatement(
                        "INSERT INTO $tableName (key_id, public_key_spki_b64, sign_count, is_dev) VALUES (?, ?, ?, ?)",
                    ).use { ins ->
                        ins.setString(1, key.keyId)
                        ins.setString(2, encoded)
                        ins.setLong(3, key.signCount)
                        ins.setBoolean(4, key.isDevelopmentEnvironment)
                        ins.executeUpdate()
                    }
                } catch (insertError: SQLException) {
                    val retried = conn.prepareStatement(
                        "UPDATE $tableName SET public_key_spki_b64 = ?, sign_count = ?, is_dev = ? WHERE key_id = ?",
                    ).use { upd ->
                        upd.setString(1, encoded)
                        upd.setLong(2, key.signCount)
                        upd.setBoolean(3, key.isDevelopmentEnvironment)
                        upd.setString(4, key.keyId)
                        upd.executeUpdate()
                    }
                    if (retried == 0) {
                        throw insertError
                    }
                }
            }
        }
    }

    override suspend fun compareAndAdvanceSignCount(keyId: String, newSignCount: Long): Boolean = withContext(Dispatchers.IO) {
        dataSource.connection.use { conn ->
            conn.prepareStatement(
                "UPDATE $tableName SET sign_count = ? WHERE key_id = ? AND sign_count < ?",
            ).use { ps ->
                ps.setLong(1, newSignCount)
                ps.setString(2, keyId)
                ps.setLong(3, newSignCount)
                ps.executeUpdate() == 1
            }
        }
    }

    private companion object {
        val TABLE_NAME_PATTERN = Regex("^[a-zA-Z0-9_]+$")
    }
}
