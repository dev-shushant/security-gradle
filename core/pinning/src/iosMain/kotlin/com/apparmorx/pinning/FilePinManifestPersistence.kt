package com.apparmorx.pinning

import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.ExperimentalForeignApi
import platform.Foundation.NSApplicationSupportDirectory
import platform.Foundation.NSData
import platform.Foundation.NSFileManager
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
 * Atomic Apple file-backed [PinManifestPersistence] storing serialized verified pin manifest
 * envelopes and rollback sequence floor in the app sandbox (excluded from iCloud backup).
 */
@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
public class FilePinManifestPersistence(
    private val filePath: String = defaultCachePath(),
) : PinManifestPersistence {
    private val lock = platform.Foundation.NSLock()

    override fun read(): PersistedPinManifest? {
        lock.lock()
        try {
            val fm = NSFileManager.defaultManager
            if (!fm.fileExistsAtPath(filePath)) return null
            val raw = NSString.stringWithContentsOfFile(filePath, encoding = NSUTF8StringEncoding, error = null)
                ?: return null
            return PinManifestPersistenceCodec.decode(raw)
        } finally {
            lock.unlock()
        }
    }

    override fun write(state: PersistedPinManifest) {
        lock.lock()
        try {
            val fm = NSFileManager.defaultManager
            val fileUrl = NSURL.fileURLWithPath(filePath)
            val parent = fileUrl.URLByDeletingLastPathComponent?.path
            if (!parent.isNullOrBlank()) {
                fm.createDirectoryAtPath(parent, withIntermediateDirectories = true, attributes = null, error = null)
            }
            val encoded = PinManifestPersistenceCodec.encode(state)
            val nsString = NSString.create(string = encoded)
            val data: NSData = nsString.dataUsingEncoding(NSUTF8StringEncoding) ?: return
            data.writeToFile(filePath, atomically = true)
            fileUrl.setResourceValue(true, forKey = NSURLIsExcludedFromBackupKey, error = null)
        } finally {
            lock.unlock()
        }
    }

    override fun clear() {
        lock.lock()
        try {
            val fm = NSFileManager.defaultManager
            if (fm.fileExistsAtPath(filePath)) {
                fm.removeItemAtPath(filePath, error = null)
            }
        } finally {
            lock.unlock()
        }
    }

    public companion object {
        public fun defaultCachePath(): String {
            val urls = NSFileManager.defaultManager.URLsForDirectory(
                directory = NSApplicationSupportDirectory,
                inDomains = NSUserDomainMask,
            )
            val base = (urls.firstOrNull() as? NSURL)?.path ?: platform.Foundation.NSTemporaryDirectory()
            return "$base/com.apparmorx/pin_manifest.cache"
        }
    }
}
