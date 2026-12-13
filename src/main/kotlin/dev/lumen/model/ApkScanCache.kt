package dev.lumen.model

import com.google.gson.Gson
import dev.lumen.BinaryEvidence
import dev.lumen.ModelArtifact
import dev.lumen.platform.LumenHome
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.UUID

/**
 * Local disk cache of APK deep-scan results keyed by package, version, path,
 * remote file size, and mtime. Eliminates redundant `adb pull` and analysis on
 * repeated scans when an APK has not changed on the device.
 */
class ApkScanCache(
    private val dir: File = File(LumenHome.dir, "cache/apk-v$SCHEMA_VERSION"),
) {
    data class Key(
        val packageName: String,
        val versionCode: Long?,
        val remotePath: String,
        val sizeBytes: Long?,
        val mtimeSec: Long?,
    ) {
        /** Require at least a version or a positive remote file size before caching. */
        val cacheable: Boolean get() = (sizeBytes != null && sizeBytes > 0L) || versionCode != null

        fun digest(): String = sha256(
            "v$SCHEMA_VERSION|$packageName|${versionCode ?: -1}|$remotePath|${sizeBytes ?: -1}|${mtimeSec ?: -1}"
                .toByteArray(Charsets.UTF_8)
        )
    }

    data class Entry(
        val schemaVersion: Int = SCHEMA_VERSION,
        val displayName: String? = null,
        val evidence: List<BinaryEvidence> = emptyList(),
        val models: List<ModelArtifact> = emptyList(),
        val bytes: Long = 0L,
        val files: Int = 0,
    )

    private val gson = Gson()

    fun get(key: Key): Entry? {
        if (!key.cacheable) return null
        val file = fileFor(key)
        if (!file.isFile) return null
        return try {
            val parsed = gson.fromJson(file.readText(Charsets.UTF_8), Entry::class.java)
            if (parsed != null && parsed.schemaVersion == SCHEMA_VERSION) parsed else null
        } catch (_: Exception) {
            null
        }
    }

    fun put(key: Key, entry: Entry) {
        if (!key.cacheable) return
        try {
            dir.mkdirs()
            val target = fileFor(key)
            val tmp = File(dir, "${target.name}.${UUID.randomUUID()}.tmp")
            tmp.writeText(gson.toJson(entry), Charsets.UTF_8)
            try {
                Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            } catch (_: Exception) {
                Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
            }
        } catch (_: Exception) {
            // Best-effort cache: never fail a scan due to local cache I/O.
        }
    }

    private fun fileFor(key: Key): File = File(dir, "${key.digest()}.json")

    companion object {
        const val SCHEMA_VERSION = 1
    }
}
