package com.apparmorx.pinning

import java.io.File
import java.nio.charset.StandardCharsets

/**
 * Atomic file-backed [PinManifestPersistence] preserving monotonic sequence floor and verified
 * signed pin manifest envelopes across process restarts.
 */
public class FilePinManifestPersistence(
    private val file: File,
) : PinManifestPersistence {
    private val lock = Any()

    override fun read(): PersistedPinManifest? = synchronized(lock) {
        if (!file.exists()) return null
        return try {
            PinManifestPersistenceCodec.decode(file.readText(StandardCharsets.UTF_8))
        } catch (_: Exception) {
            null
        }
    }

    override fun write(state: PersistedPinManifest) {
        synchronized(lock) {
            file.parentFile?.mkdirs()
            val temp = File(file.parentFile, "${file.name}.tmp")
            temp.writeText(PinManifestPersistenceCodec.encode(state), StandardCharsets.UTF_8)
            if (!temp.renameTo(file)) {
                file.writeText(PinManifestPersistenceCodec.encode(state), StandardCharsets.UTF_8)
                temp.delete()
            }
        }
    }

    override fun clear() {
        synchronized(lock) {
            if (file.exists()) {
                file.delete()
            }
        }
    }
}
