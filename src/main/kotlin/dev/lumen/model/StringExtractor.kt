package dev.lumen.model

import java.io.InputStream

/**
 * Streaming `strings(1)` replacement that never buffers the whole binary.
 *
 * It emits:
 * - runs of printable ASCII / valid UTF-8 (C strings, Swift literals, JSON blobs);
 * - UTF-16LE runs that contain CJK text (Objective-C `@"中文"` literals live in
 *   `__ustring` as UTF-16LE, so a plain UTF-8 pass misses Chinese prompts).
 */
class StringExtractor(
    private val minAscii: Int = 5,
    private val minUtf16: Int = 3,
    private val maxLength: Int = 8_192,
    private val onString: (offset: Long, text: String) -> Unit,
) {
    private var runBuf = ByteArray(256)
    private var runSize = 0
    private var runStart = 0L
    private var runChars = 0
    private var runHasWide = false
    private var pendingContinuation = 0
    private var position = 0L

    // (parity, bigEndian): LE covers Obj-C __ustring, BE covers binary plists.
    private val lanes = arrayOf(
        Utf16Lane(0, false), Utf16Lane(1, false), Utf16Lane(0, true), Utf16Lane(1, true),
    )

    fun feed(buffer: ByteArray, length: Int) {
        for (index in 0 until length) {
            val byte = buffer[index].toInt() and 0xFF
            feedUtf8(byte)
            for (lane in lanes) lane.feed(byte, position)
            position++
        }
    }

    fun finish() {
        flushUtf8()
        lanes.forEach { it.flush() }
    }

    fun consume(input: InputStream, maxBytes: Long, onChunk: (ByteArray, Int) -> Unit = { _, _ -> }): Long {
        val buffer = ByteArray(1 shl 16)
        var total = 0L
        while (total < maxBytes) {
            val want = minOf(buffer.size.toLong(), maxBytes - total).toInt()
            val read = input.read(buffer, 0, want)
            if (read < 0) break
            onChunk(buffer, read)
            feed(buffer, read)
            total += read
        }
        finish()
        return total
    }

    private fun writeRunByte(byte: Int) {
        if (runSize == runBuf.size) {
            runBuf = runBuf.copyOf(runBuf.size shl 1)
        }
        runBuf[runSize++] = byte.toByte()
    }

    private fun feedUtf8(byte: Int) {
        if (pendingContinuation > 0) {
            if (byte and 0xC0 == 0x80) {
                writeRunByte(byte)
                pendingContinuation--
                if (pendingContinuation == 0) runChars++
                return
            }
            // Broken multi-byte sequence: drop what we had of it.
            pendingContinuation = 0
            flushUtf8()
        }
        when {
            byte == 0x09 || byte in 0x20..0x7E -> appendUtf8Start(byte, 0)
            byte in 0xC2..0xDF -> appendUtf8Start(byte, 1)
            byte in 0xE0..0xEF -> appendUtf8Start(byte, 2)
            byte in 0xF0..0xF4 -> appendUtf8Start(byte, 3)
            else -> flushUtf8()
        }
    }

    private fun appendUtf8Start(byte: Int, continuation: Int) {
        if (runSize == 0) runStart = position
        writeRunByte(byte)
        if (continuation == 0) {
            runChars++
        } else {
            pendingContinuation = continuation
            runHasWide = true
        }
        if (runSize >= maxLength) flushUtf8()
    }

    private fun flushUtf8() {
        if (runSize == 0) return
        val text = if (runChars >= minAscii || (runHasWide && runChars >= 2)) {
            String(runBuf, 0, runSize, Charsets.UTF_8)
        } else null
        runSize = 0
        runChars = 0
        runHasWide = false
        pendingContinuation = 0
        if (text != null) onString(runStart, text)
    }

    private inner class Utf16Lane(private val parity: Int, private val bigEndian: Boolean) {
        private var first = -1
        private var firstOffset = 0L
        private val text = StringBuilder()
        private var start = 0L
        private var cjk = 0

        /** A lane pairs the byte at an offset ≡ parity (mod 2) with the next byte. */
        fun feed(byte: Int, offset: Long) {
            if ((offset and 1L).toInt() == parity) {
                first = byte
                firstOffset = offset
                return
            }
            if (first < 0) return
            val unit = if (bigEndian) (first shl 8) or byte else first or (byte shl 8)
            first = -1
            if (isWanted(unit)) {
                if (text.isEmpty()) start = firstOffset
                text.append(unit.toChar())
                if (isCjk(unit)) cjk++
                if (text.length >= maxLength) flush()
            } else {
                flush()
            }
        }

        fun flush() {
            if (text.length >= minUtf16 && cjk >= 2) onString(start, text.toString())
            text.setLength(0)
            cjk = 0
        }

        private fun isWanted(unit: Int): Boolean =
            unit == 0x09 || unit in 0x20..0x7E || isCjk(unit)

        private fun isCjk(unit: Int): Boolean =
            unit in 0x4E00..0x9FFF || unit in 0x3000..0x303F || unit in 0xFF00..0xFFEF

        override fun toString(): String = "Utf16Lane($parity, be=$bigEndian)"
    }
}
