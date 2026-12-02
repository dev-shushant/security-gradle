package com.apparmorx.rasp

import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.zip.Adler32
import java.util.zip.ZipFile

/**
 * APK structural, DEX header, ELF header, and payload digest verifier usable both with and without
 * the AGP `policy.properties` asset.
 */
public object AndroidApkVerifier {
    private val REPACKAGING_MARKERS = setOf(
        "apktool.yml",
        "classes.dex.bak",
        "classes.dex.dex",
        "smali",
        "original/META-INF",
    )

    private val VALID_DEX_MAGICS = listOf(
        byteArrayOf(0x64, 0x65, 0x78, 0x0a, 0x30, 0x33, 0x35, 0x00),
        byteArrayOf(0x64, 0x65, 0x78, 0x0a, 0x30, 0x33, 0x37, 0x00),
        byteArrayOf(0x64, 0x65, 0x78, 0x0a, 0x30, 0x33, 0x38, 0x00),
        byteArrayOf(0x64, 0x65, 0x78, 0x0a, 0x30, 0x33, 0x39, 0x00),
    )

    public fun verify(
        apkFile: File,
        expectedDigests: Map<String, String> = emptyMap(),
        requireEmbeddedPolicyAsset: Boolean = false,
    ): Boolean {
        if (!apkFile.exists() || !apkFile.canRead()) return false
        return try {
            ZipFile(apkFile).use { zip ->
                val entries = zip.entries().asSequence().toList()
                val entryNames = entries.map { it.name }.toSet()

                if ("classes.dex" !in entryNames) return false
                if ("AndroidManifest.xml" !in entryNames) return false
                if (requireEmbeddedPolicyAsset && "assets/apparmorx/policy.properties" !in entryNames) return false

                for (marker in REPACKAGING_MARKERS) {
                    if (entryNames.any { it.contains(marker) }) return false
                }

                val dexEntries = entries.filter { it.name.matches(Regex("""classes\d*\.dex""")) }
                if (dexEntries.isEmpty()) return false
                for (dexEntry in dexEntries) {
                    val bytes = zip.getInputStream(dexEntry).use { it.readBytes() }
                    if (!verifyDexStructure(bytes, dexEntry.size)) return false
                }

                for ((path, expectedSha256) in expectedDigests) {
                    val entry = zip.getEntry(path) ?: return false
                    val bytes = zip.getInputStream(entry).use { it.readBytes() }
                    val actualSha256 = sha256(bytes)
                    if (!actualSha256.equals(expectedSha256, ignoreCase = true)) return false
                }

                val nativeEntries = entries.filter { it.name.startsWith("lib/") && it.name.endsWith(".so") }
                for (libEntry in nativeEntries) {
                    val header = ByteArray(16)
                    val readCount = zip.getInputStream(libEntry).use { it.read(header) }
                    if (readCount < 16) return false
                    if (header[0] != 0x7f.toByte() ||
                        header[1] != 'E'.code.toByte() ||
                        header[2] != 'L'.code.toByte() ||
                        header[3] != 'F'.code.toByte()
                    ) {
                        return false
                    }
                }
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    internal fun verifyDexStructure(dexBytes: ByteArray, expectedSize: Long): Boolean {
        if (dexBytes.size < 112) return false
        if (expectedSize > 0 && dexBytes.size.toLong() != expectedSize) return false
        val validMagic = VALID_DEX_MAGICS.any { magic -> magic.indices.all { i -> dexBytes[i] == magic[i] } }
        if (!validMagic) return false

        val buffer = ByteBuffer.wrap(dexBytes).order(ByteOrder.LITTLE_ENDIAN)
        val storedChecksum = buffer.getInt(8)
        val storedSignature = ByteArray(20)
        System.arraycopy(dexBytes, 12, storedSignature, 0, 20)
        val storedFileSize = buffer.getInt(32)
        if (storedFileSize != dexBytes.size) return false

        val adler = Adler32()
        adler.update(dexBytes, 12, dexBytes.size - 12)
        if (adler.value.toInt() != storedChecksum) return false

        val sha1 = MessageDigest.getInstance("SHA-1")
        sha1.update(dexBytes, 32, dexBytes.size - 32)
        if (!sha1.digest().contentEquals(storedSignature)) return false
        return true
    }

    internal fun createSyntheticDex(payload: ByteArray): ByteArray {
        val totalSize = 112 + payload.size
        val dex = ByteArray(totalSize)
        val magic = byteArrayOf(0x64, 0x65, 0x78, 0x0a, 0x30, 0x33, 0x35, 0x00)
        System.arraycopy(magic, 0, dex, 0, 8)
        System.arraycopy(payload, 0, dex, 112, payload.size)

        val buffer = ByteBuffer.wrap(dex).order(ByteOrder.LITTLE_ENDIAN)
        buffer.putInt(32, totalSize)
        buffer.putInt(36, 112)
        buffer.putInt(40, 0x12345678)

        val sha1 = MessageDigest.getInstance("SHA-1")
        sha1.update(dex, 32, totalSize - 32)
        System.arraycopy(sha1.digest(), 0, dex, 12, 20)

        val adler = Adler32()
        adler.update(dex, 12, totalSize - 12)
        buffer.putInt(8, adler.value.toInt())
        return dex
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}
