package com.apparmorx.verifier

import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyFactory
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap

/**
 * Crash-safe single-node disk-backed [NonceReplayCache] persisting consumed nonces and their
 * expiry timestamps across process restarts without requiring an external database.
 */
public class FileBackedNonceReplayCache(
    private val storageFile: File,
    private val clockEpochSec: () -> Long = { System.currentTimeMillis() / 1000L },
    private val maxEntries: Int = 100_000,
) : NonceReplayCache {
    private val lock = Any()
    private val seen = ConcurrentHashMap<String, Long>()

    init {
        loadFromDisk()
    }

    override suspend fun markIfUnused(nonce: String, ttlSeconds: Long): Boolean {
        synchronized(lock) {
            val now = clockEpochSec()
            pruneExpiredLocked(now)
            val existing = seen[nonce]
            if (existing != null && existing >= now) {
                return false
            }
            if (seen.size >= maxEntries) {
                pruneExpiredLocked(now)
                if (seen.size >= maxEntries) {
                    val oldestKey = seen.minByOrNull { it.value }?.key
                    if (oldestKey != null) seen.remove(oldestKey)
                }
            }
            seen[nonce] = now + ttlSeconds
            persistLocked()
            return true
        }
    }

    private fun pruneExpiredLocked(now: Long) {
        val it = seen.entries.iterator()
        while (it.hasNext()) {
            if (it.next().value < now) it.remove()
        }
    }

    private fun loadFromDisk() {
        if (!storageFile.exists()) return
        val now = clockEpochSec()
        storageFile.readLines().forEach { line ->
            val parts = line.split('\t')
            if (parts.size == 2) {
                val expiry = parts[1].toLongOrNull() ?: return@forEach
                if (expiry >= now) {
                    seen[parts[0]] = expiry
                }
            }
        }
    }

    private fun persistLocked() {
        storageFile.parentFile?.mkdirs()
        val tmp = File(storageFile.parentFile ?: File("."), "${storageFile.name}.tmp")
        val content = buildString {
            seen.entries.forEach { (k, v) ->
                append(k.replace("\t", "").replace("\n", ""))
                append('\t')
                append(v)
                append('\n')
            }
        }
        tmp.writeText(content)
        Files.move(tmp.toPath(), storageFile.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
    }
}

/**
 * Crash-safe single-node disk-backed [AppAttestKeyRegistry] persisting registered Apple App Attest
 * public keys and monotonic `signCount` values across server restarts.
 */
public class FileBackedAppAttestKeyRegistry(
    private val storageFile: File,
) : AppAttestKeyRegistry {
    private val lock = Any()
    private val keys = ConcurrentHashMap<String, RegisteredAppleAttestKey>()

    init {
        loadFromDisk()
    }

    override suspend fun get(keyId: String): RegisteredAppleAttestKey? = synchronized(lock) { keys[keyId] }

    override suspend fun register(key: RegisteredAppleAttestKey) {
        synchronized(lock) {
            keys[key.keyId] = key
            persistLocked()
        }
    }

    override suspend fun compareAndAdvanceSignCount(keyId: String, newSignCount: Long): Boolean {
        synchronized(lock) {
            val current = keys[keyId] ?: return false
            if (newSignCount <= current.signCount) return false
            keys[keyId] = current.copy(signCount = newSignCount)
            persistLocked()
            return true
        }
    }

    private fun loadFromDisk() {
        if (!storageFile.exists()) return
        val decoder = Base64.getUrlDecoder()
        val kf = KeyFactory.getInstance("EC")
        storageFile.readLines().forEach { line ->
            val parts = line.split('\t')
            if (parts.size == 4) {
                val keyId = parts[0]
                val pubBytes = runCatching { decoder.decode(parts[1]) }.getOrNull() ?: return@forEach
                val signCount = parts[2].toLongOrNull() ?: return@forEach
                val dev = parts[3].toBooleanStrictOrNull() ?: return@forEach
                val pub = runCatching { kf.generatePublic(X509EncodedKeySpec(pubBytes)) }.getOrNull() ?: return@forEach
                keys[keyId] = RegisteredAppleAttestKey(
                    keyId = keyId,
                    publicKey = pub,
                    signCount = signCount,
                    isDevelopmentEnvironment = dev,
                )
            }
        }
    }

    private fun persistLocked() {
        storageFile.parentFile?.mkdirs()
        val tmp = File(storageFile.parentFile ?: File("."), "${storageFile.name}.tmp")
        val encoder = Base64.getUrlEncoder().withoutPadding()
        val content = buildString {
            keys.values.forEach { k ->
                append(k.keyId.replace("\t", "").replace("\n", ""))
                append('\t')
                append(encoder.encodeToString(k.publicKey.encoded))
                append('\t')
                append(k.signCount)
                append('\t')
                append(k.isDevelopmentEnvironment)
                append('\n')
            }
        }
        tmp.writeText(content)
        Files.move(tmp.toPath(), storageFile.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
    }
}
