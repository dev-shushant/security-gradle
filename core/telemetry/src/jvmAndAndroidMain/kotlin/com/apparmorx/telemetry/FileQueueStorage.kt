package com.apparmorx.telemetry

import java.io.File

/**
 * Thread-safe, atomic-rename file-backed [QueueStorage] for JVM and Android (`noBackupFilesDir`).
 */
public class FileQueueStorage(
    private val file: File,
) : QueueStorage {
    private val lock = Any()

    override fun readLines(): List<String> = synchronized(lock) {
        if (!file.exists() || !file.isFile) return emptyList()
        file.readLines(Charsets.UTF_8).filter { it.isNotBlank() }
    }

    override fun writeLines(lines: List<String>) {
        synchronized(lock) {
            val parent = file.parentFile
            if (parent != null && !parent.exists()) {
                parent.mkdirs()
            }
            if (lines.isEmpty()) {
                if (file.exists()) file.delete()
                return
            }
            val tmp = File(parent ?: file.absoluteFile.parentFile, "${file.name}.${System.nanoTime()}.tmp")
            tmp.writeText(lines.joinToString("\n") + "\n", Charsets.UTF_8)
            if (!tmp.renameTo(file)) {
                tmp.copyTo(file, overwrite = true)
                tmp.delete()
            }
        }
    }

    override fun clear() {
        synchronized(lock) {
            if (file.exists()) file.delete()
        }
    }
}
