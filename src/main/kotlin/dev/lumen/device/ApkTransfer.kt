package dev.lumen.device

import dev.lumen.adb.Adb
import dev.lumen.adb.shellQuote
import dev.lumen.model.ApkStreamExtractor
import java.io.File
import java.io.FileOutputStream
import java.io.OutputStream
import java.security.DigestInputStream
import java.security.MessageDigest
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/** A scan owns its partial files. Only a complete APK may reach the analyzer and cache. */
internal class ApkTransfer(private val adb: Adb, private val connection: ScanConnection) {
    private val recovery = ReentrantLock(true)

    fun download(remote: String, local: File, expectedSize: Long?, expectedMtime: Long?): Boolean {
        var complete = false
        try {
            // adb pull may unlink its own partial file. Own the bytes from the start for
            // large APKs. Small ones normally need just a single, cheap pull.
            val large = (expectedSize ?: 0) >= ApkStreamExtractor.STREAM_THRESHOLD_BYTES
            val recoveryAttempt = if (large) 0 else 1
            repeat(MAX_PULLS) { attempt ->
                if (!connection.isAvailable()) return false
                if (attempt == recoveryAttempt) {
                    val outcome = if (attempt == 0 && !connection.hasReconnected) {
                        resumeFile(remote, local, expectedSize, expectedMtime)
                    } else {
                        // Serialize new recovery work on a link that has already dropped.
                        recovery.withLock { resumeFile(remote, local, expectedSize, expectedMtime) }
                    }
                    when (outcome) {
                        Recovery.COMPLETE -> {
                            complete = true
                            return true
                        }
                        Recovery.FAILED -> return false
                        Recovery.RESTART -> if (!connection.isAvailable()) return false
                    }
                }
                if (local.exists() && !local.delete()) return false
                val result = adb.pull(connection.serial, remote, local)
                val bytes = local.length()
                if (result.ok && local.isFile && bytes > 0 && (expectedSize == null || bytes == expectedSize)) {
                    complete = true
                    return true
                }
                if (attempt + 1 == MAX_PULLS || permanentError.containsMatchIn(result.output)) return false
                if (!connection.retry(disconnected = result.disconnected || result.ok || bytes > 0)) return false
            }
            return false
        } finally {
            if (!complete) local.delete()
        }
    }

    private enum class Recovery { COMPLETE, RESTART, FAILED }
    private data class Metadata(val size: Long, val mtime: Long)

    private fun resumeFile(remote: String, local: File, expectedSize: Long?, expectedMtime: Long?): Recovery {
        if (!connection.isAvailable()) return Recovery.FAILED
        val path = shellQuote(remote)
        val source = stat(path) ?: return Recovery.RESTART
        if (source.size <= 0 || (expectedSize != null && source.size != expectedSize) ||
            (expectedMtime != null && source.mtime != expectedMtime)
        ) return Recovery.FAILED

        val checksum = connection.read { adb.shell(connection.serial, "sha256sum $path", timeoutSec = 120) }
        // Older devices may lack sha256sum. Discard the partial and use a fresh adb pull.
        val digest = if (checksum.ok) hashPrefix.find(checksum.output.trim())?.value else null
        if (digest == null || local.length() >= source.size) return Recovery.RESTART

        var stalled = 0
        repeat(MAX_SEGMENTS) { attempt ->
            if (!connection.isAvailable()) return Recovery.FAILED
            val offset = local.length()
            // tail counts bytes from 1. Disconnected adb exec-out can return 0 with a short body.
            val command = "tail -c +${offset + 1} $path 2>/dev/null"
            val ok = adb.execRawStreaming(listOf("-s", connection.serial, "exec-out", command)) { input ->
                FileOutputStream(local, true).use { output -> input.copyTo(output, 128 * 1024) }
            }
            val bytes = local.length()
            if (bytes > source.size) return Recovery.FAILED
            if (bytes == source.size) {
                if (!ok && !connection.retry(disconnected = true)) return Recovery.FAILED
                if (stat(path) != source || !digest.equals(local.sha256(), ignoreCase = true)) return Recovery.FAILED
                if (offset > 0) connection.resumed(offset)
                return Recovery.COMPLETE
            }
            if (attempt + 1 == MAX_SEGMENTS || !connection.retry(disconnected = true)) return Recovery.FAILED
            stalled = if (bytes == offset) stalled + 1 else 0
            if (stalled >= MAX_STALLS) return Recovery.RESTART
        }
        return Recovery.FAILED
    }

    private fun stat(path: String): Metadata? {
        val result = connection.read { adb.shell(connection.serial, "stat -c '%s %Y' -- $path", timeoutSec = 15) }
        if (!result.ok) return null
        val fields = result.output.trim().split(Regex("\\s+"))
        if (fields.size != 2) return null
        return Metadata(fields[0].toLongOrNull() ?: return null, fields[1].toLongOrNull() ?: return null)
    }

    private fun File.sha256(): String {
        val hash = MessageDigest.getInstance("SHA-256")
        DigestInputStream(inputStream(), hash).use { it.transferTo(OutputStream.nullOutputStream()) }
        return hash.digest().toHexString()
    }

    private companion object {
        const val MAX_PULLS = 3
        const val MAX_SEGMENTS = 16
        const val MAX_STALLS = 2
        val hashPrefix = Regex("^[0-9a-fA-F]{64}(?=\\s|$)")
        val permanentError = Regex(
            "permission denied|no such file or directory|does not exist|no space left|read-only file system",
            RegexOption.IGNORE_CASE,
        )
    }
}
