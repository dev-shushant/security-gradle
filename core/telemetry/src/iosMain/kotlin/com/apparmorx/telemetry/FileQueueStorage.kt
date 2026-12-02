package com.apparmorx.telemetry

import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.ExperimentalForeignApi
import platform.Foundation.NSApplicationSupportDirectory
import platform.Foundation.NSData
import platform.Foundation.NSFileManager
import platform.Foundation.NSLock
import platform.Foundation.NSString
import platform.Foundation.NSURL
import platform.Foundation.NSURLIsExcludedFromBackupKey
import platform.Foundation.NSUTF8StringEncoding
import platform.Foundation.NSUserDomainMask
import platform.Foundation.create
import platform.Foundation.dataUsingEncoding
import platform.Foundation.stringWithContentsOfFile
import platform.Foundation.writeToFile

/**
 * Thread-safe file-backed [QueueStorage] for iOS/Darwin (`Library/Application Support/apparmorx`).
 * Marks the queue file excluded from iCloud backup to mirror Android `noBackupFilesDir`.
 */
@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
public class FileQueueStorage(
    private val filePath: String,
) : QueueStorage {
    private val lock = NSLock()
    private val fileManager = NSFileManager.defaultManager

    override fun readLines(): List<String> {
        lock.lock()
        return try {
            if (!fileManager.fileExistsAtPath(filePath)) return emptyList()
            val content = NSString.stringWithContentsOfFile(filePath, encoding = NSUTF8StringEncoding, error = null)
                ?: return emptyList()
            content.split('\n').filter { it.isNotBlank() }
        } finally {
            lock.unlock()
        }
    }

    override fun writeLines(lines: List<String>) {
        lock.lock()
        try {
            if (lines.isEmpty()) {
                if (fileManager.fileExistsAtPath(filePath)) {
                    fileManager.removeItemAtPath(filePath, error = null)
                }
                return
            }
            val slashIdx = filePath.lastIndexOf('/')
            if (slashIdx > 0) {
                val dir = filePath.substring(0, slashIdx)
                fileManager.createDirectoryAtPath(dir, withIntermediateDirectories = true, attributes = null, error = null)
            }
            val payload = lines.joinToString("\n") + "\n"
            val data: NSData = NSString.create(string = payload).dataUsingEncoding(NSUTF8StringEncoding) ?: return
            data.writeToFile(filePath, atomically = true)
            val url = NSURL.fileURLWithPath(filePath)
            url.setResourceValue(true, forKey = NSURLIsExcludedFromBackupKey, error = null)
        } finally {
            lock.unlock()
        }
    }

    override fun clear() {
        lock.lock()
        try {
            if (fileManager.fileExistsAtPath(filePath)) {
                fileManager.removeItemAtPath(filePath, error = null)
            }
        } finally {
            lock.unlock()
        }
    }

    public companion object {
        public fun defaultQueuePath(fileName: String = "apparmorx_telemetry.queue"): String {
            val urls = fileManagerDefaultAppSupport()
            val base = urls ?: platform.Foundation.NSTemporaryDirectory()
            return "$base/apparmorx/$fileName"
        }

        private fun fileManagerDefaultAppSupport(): String? {
            val urls = NSFileManager.defaultManager.URLsForDirectory(
                directory = NSApplicationSupportDirectory,
                inDomains = NSUserDomainMask,
            )
            val first = urls.firstOrNull() as? NSURL ?: return null
            return first.path
        }
    }
}
