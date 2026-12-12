package dev.lumen.ios

import java.io.InputStream

/**
 * Parser for the framed byte stream produced by the iOS deep-scan script.
 *
 * ```
 * \n#LUMEN-LS-<nonce>\t<container>\t<size>\t<path>\n
 * \n#LUMEN-MISS-<nonce>\t<path>\n
 * \n#LUMEN-FILE-<nonce>\t<mode>\t<container>\t<size>\t<path>\n<raw bytes>\n#LUMEN-END-<nonce>\n
 * ```
 *
 * Content is terminated by a per-scan random marker rather than a length, so a
 * file that turns unreadable mid-read (Data Protection) cannot desynchronise
 * the stream. Raw bytes reach the callback as a stream and are never buffered whole.
 */
class FrameStream(input: InputStream, nonce: String) {
    private val input = input.buffered(1 shl 16)
    private val filePrefix = "#LUMEN-FILE-$nonce\t"
    private val listPrefix = "#LUMEN-LS-$nonce\t"
    private val missPrefix = "#LUMEN-MISS-$nonce\t"
    private val infoPrefix = "#LUMEN-INFO-$nonce\t"
    private val endMarker = "\n#LUMEN-END-$nonce\n".toByteArray(Charsets.UTF_8)

    data class Header(val mode: String, val container: String, val size: Long, val path: String)

    fun forEach(
        onList: (container: String, size: Long, path: String) -> Unit = { _, _, _ -> },
        onMissing: (String) -> Unit = {},
        onInfo: (String) -> Unit = {},
        onFrame: (Header, InputStream) -> Unit,
    ) {
        while (true) {
            val line = readLine() ?: break
            when {
                line.startsWith(listPrefix) -> {
                    val parts = line.removePrefix(listPrefix).split('\t', limit = 3)
                    if (parts.size == 3) onList(parts[0], parts[1].toLongOrNull() ?: -1, parts[2])
                }
                line.startsWith(missPrefix) -> onMissing(line.removePrefix(missPrefix))
                line.startsWith(infoPrefix) -> onInfo(line.removePrefix(infoPrefix))
                line.startsWith(filePrefix) -> {
                    val parts = line.removePrefix(filePrefix).split('\t', limit = 4)
                    val content = DelimitedInputStream(input, endMarker)
                    try {
                        if (parts.size == 4) {
                            onFrame(Header(parts[0], parts[1], parts[2].toLongOrNull() ?: -1, parts[3]), content)
                        }
                    } finally {
                        content.drain()
                    }
                }
                else -> Unit
            }
        }
    }

    private fun readLine(): String? {
        val buffer = java.io.ByteArrayOutputStream(128)
        while (true) {
            val byte = input.read()
            if (byte < 0) return if (buffer.size() == 0) null else buffer.toString(Charsets.UTF_8)
            if (byte == '\n'.code) return buffer.toString(Charsets.UTF_8)
            if (buffer.size() < MAX_LINE) buffer.write(byte)
        }
    }

    companion object {
        private const val MAX_LINE = 16_384
    }
}

/**
 * Yields bytes from [source] up to (not including) [marker], then reports EOF.
 * Uses a KMP automaton so partial marker matches inside content are emitted intact.
 */
internal class DelimitedInputStream(
    private val source: InputStream,
    private val marker: ByteArray,
) : InputStream() {
    private val failure = IntArray(marker.size).also { table ->
        var k = 0
        for (index in 1 until marker.size) {
            while (k > 0 && marker[index] != marker[k]) k = table[k - 1]
            if (marker[index] == marker[k]) k++
            table[index] = k
        }
    }
    private var matched = 0
    private var finished = false

    // Pending output bytes; never more than marker.size + 1 at a time.
    private val pending = ByteArray(marker.size + 1)
    private var pendingHead = 0
    private var pendingCount = 0

    private fun emit(byte: Byte) {
        pending[(pendingHead + pendingCount) % pending.size] = byte
        pendingCount++
    }

    private fun take(): Byte {
        val value = pending[pendingHead]
        pendingHead = (pendingHead + 1) % pending.size
        pendingCount--
        return value
    }

    override fun read(): Int {
        while (pendingCount == 0) {
            if (finished) return -1
            step()
        }
        return take().toInt() and 0xFF
    }

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (len == 0) return 0
        var count = 0
        while (count < len) {
            if (pendingCount == 0) {
                if (finished) break
                step()
                continue
            }
            b[off + count++] = take()
        }
        return if (count == 0) -1 else count
    }

    private fun step() {
        val value = source.read()
        if (value < 0) {
            // Stream ended without a marker: the partial match was content.
            for (index in 0 until matched) emit(marker[index])
            matched = 0
            finished = true
            return
        }
        val byte = value.toByte()
        var k = matched
        // Fall back through the KMP table; bytes that can no longer start the marker are content.
        while (k > 0 && marker[k] != byte) {
            val next = failure[k - 1]
            for (index in 0 until k - next) emit(marker[index])
            k = next
        }
        if (marker[k] == byte) {
            matched = k + 1
            if (matched == marker.size) {
                matched = 0
                finished = true
            }
        } else {
            emit(byte)
            matched = 0
        }
    }

    override fun close() = Unit

    fun drain() {
        val skip = ByteArray(1 shl 14)
        while (read(skip, 0, skip.size) >= 0) {
            // Discard the remaining frame content.
        }
    }
}
