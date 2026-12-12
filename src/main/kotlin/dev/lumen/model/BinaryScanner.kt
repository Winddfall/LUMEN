package dev.lumen.model

import dev.lumen.BinaryEvidence
import dev.lumen.BinarySignal
import dev.lumen.SignalKind
import java.io.InputStream
import java.security.MessageDigest

/**
 * Streams a binary (Mach-O, ELF .so, DEX, JS bundle, ...) through a single-pass
 * byte-level Aho-Corasick matcher and keeps a bounded, de-duplicated set of LLM
 * signals. Strings are decoded only around actual signature hits. The binary is
 * never written to disk and never executed.
 */
object BinaryScanner {
    const val DEFAULT_MAX_BYTES = 768L * 1024 * 1024
    private const val MAX_PER_KIND = 40
    private const val MAX_STRING_BYTES = 8_192
    private const val WINDOW_BACK = MAX_STRING_BYTES
    private const val WINDOW_AHEAD = MAX_STRING_BYTES
    private const val CHUNK_SIZE = 128 * 1024
    private const val MIN_ASCII = 5
    private const val MIN_UTF16 = 3

    fun scan(
        container: String,
        path: String,
        input: InputStream,
        declaredSize: Long? = null,
        includeSensitive: Boolean = false,
        maxBytes: Long = DEFAULT_MAX_BYTES,
        computeHash: (() -> String)? = null,
    ): BinaryEvidence? {
        val digest = if (computeHash == null) MessageDigest.getInstance("SHA-256") else null
        val collector = SignalCollector()
        val read = scanStream(input, maxBytes, includeSensitive, digest, collector)
        val signals = collector.result()
        if (signals.isEmpty()) return null
        val complete = declaredSize == null || read >= declaredSize
        val hash = if (!complete) {
            null
        } else if (computeHash != null) {
            computeHash()
        } else {
            digest!!.digest().joinToString("") { "%02x".format(it) }
        }
        return BinaryEvidence(
            container = container,
            path = path,
            sizeBytes = declaredSize ?: read,
            sha256 = hash,
            signals = signals,
        )
    }

    /**
     * A binary qualifies as LLM-capable only when several independent families agree.
     * Single words such as "llm_model" or "qwen" appear in unrelated SDKs and UI copy.
     */
    fun isLlmCapable(evidence: BinaryEvidence): Boolean {
        val kinds = evidence.kinds
        val engine = SignalKind.LLM_RUNTIME in kinds
        val loader = evidence.signals.count { it.kind == SignalKind.LLM_LOADER } >= 2
        val supporting = listOf(
            SignalKind.TOKENIZER, SignalKind.LORA, SignalKind.MODEL_FAMILY,
            SignalKind.REMOTE_MODEL, SignalKind.PROMPT, SignalKind.BUSINESS,
        ).count { it in kinds }
        return (engine && (loader || supporting >= 1)) || (loader && supporting >= 2)
    }

    private fun scanStream(
        input: InputStream,
        maxBytes: Long,
        includeSensitive: Boolean,
        digest: MessageDigest?,
        collector: SignalCollector,
    ): Long {
        val matcher = LlmSignatures.byteMatcher
        val buf = ByteArray(WINDOW_BACK + CHUNK_SIZE + WINDOW_AHEAD)
        var validEnd = 0
        var scanIdx = 0
        var bufBaseOffset = 0L
        var totalRead = 0L
        var eof = false
        var state = 0

        var lastUtf8End = -1L
        val lastUtf16End = LongArray(4) { -1L }

        while (true) {
            while (!eof && validEnd < buf.size && totalRead < maxBytes) {
                val want = minOf((buf.size - validEnd).toLong(), maxBytes - totalRead).toInt()
                val n = input.read(buf, validEnd, want)
                if (n < 0) {
                    eof = true
                    break
                }
                if (n > 0) {
                    digest?.update(buf, validEnd, n)
                    validEnd += n
                    totalRead += n
                }
            }
            if (totalRead >= maxBytes) eof = true

            val scanLimit = if (eof) validEnd else maxOf(scanIdx, validEnd - WINDOW_AHEAD)
            while (scanIdx < scanLimit) {
                state = matcher.step(state, buf[scanIdx].toInt())
                val mask = matcher.outputMask(state)
                if (mask != 0) {
                    val absPos = bufBaseOffset + scanIdx
                    if ((mask and ByteAhoCorasick.TAG_UTF8) != 0 && absPos >= lastUtf8End) {
                        lastUtf8End = handleUtf8Hit(
                            buf, validEnd, scanIdx, bufBaseOffset, includeSensitive, collector, lastUtf8End,
                        )
                    }
                    if ((mask and ByteAhoCorasick.TAG_UTF16LE) != 0 && scanIdx >= 1) {
                        val lane = ((absPos - 1) and 1L).toInt()
                        if (absPos >= lastUtf16End[lane]) {
                            lastUtf16End[lane] = handleUtf16Hit(
                                buf, validEnd, scanIdx, bufBaseOffset, bigEndian = false,
                                includeSensitive, collector, lastUtf16End[lane],
                            )
                        }
                    }
                    if ((mask and ByteAhoCorasick.TAG_UTF16BE) != 0 && scanIdx >= 1) {
                        val lane = 2 + ((absPos - 1) and 1L).toInt()
                        if (absPos >= lastUtf16End[lane]) {
                            lastUtf16End[lane] = handleUtf16Hit(
                                buf, validEnd, scanIdx, bufBaseOffset, bigEndian = true,
                                includeSensitive, collector, lastUtf16End[lane],
                            )
                        }
                    }
                }
                scanIdx++
            }

            if (eof) break

            val keepStart = (scanIdx - WINDOW_BACK).coerceAtLeast(0)
            if (keepStart > 0) {
                val keepLen = validEnd - keepStart
                System.arraycopy(buf, keepStart, buf, 0, keepLen)
                bufBaseOffset += keepStart
                scanIdx -= keepStart
                validEnd = keepLen
            }
        }
        return totalRead
    }

    private fun handleUtf8Hit(
        buf: ByteArray,
        validEnd: Int,
        pos: Int,
        bufBaseOffset: Long,
        includeSensitive: Boolean,
        collector: SignalCollector,
        prevEnd: Long,
    ): Long {
        var s = pos
        val bPos = buf[s].toInt() and 0xFF
        if ((bPos and 0xC0) == 0x80) {
            val lead = findUtf8Lead(buf, s)
            if (lead < 0) return prevEnd
            s = lead
        } else if (!isAsciiPrintable(bPos) && utf8SeqLen(bPos) == 0) {
            return prevEnd
        }

        val minStart = (pos - MAX_STRING_BYTES).coerceAtLeast(0)
        while (s > minStart) {
            val prev = buf[s - 1].toInt() and 0xFF
            if (isAsciiPrintable(prev)) {
                s--
            } else if ((prev and 0xC0) == 0x80) {
                val lead = findUtf8Lead(buf, s - 1)
                if (lead >= minStart) {
                    s = lead
                } else {
                    break
                }
            } else {
                break
            }
        }

        var e = s
        var chars = 0
        var hasWide = false
        val maxEnd = minOf(validEnd, s + MAX_STRING_BYTES)
        while (e < maxEnd) {
            val b = buf[e].toInt() and 0xFF
            if (isAsciiPrintable(b)) {
                e++
                chars++
            } else {
                val len = utf8SeqLen(b)
                if (len == 0 || e + len > maxEnd) break
                var ok = true
                for (k in 1 until len) {
                    if ((buf[e + k].toInt() and 0xC0) != 0x80) {
                        ok = false
                        break
                    }
                }
                if (!ok) break
                e += len
                chars++
                hasWide = true
            }
        }

        if (e <= pos || (chars < MIN_ASCII && !(hasWide && chars >= 2))) return prevEnd
        val text = String(buf, s, e - s, Charsets.UTF_8)
        LlmSignatures.scan(text, bufBaseOffset + s, includeSensitive).forEach(collector::add)
        return bufBaseOffset + e
    }

    private fun handleUtf16Hit(
        buf: ByteArray,
        validEnd: Int,
        pos: Int,
        bufBaseOffset: Long,
        bigEndian: Boolean,
        includeSensitive: Boolean,
        collector: SignalCollector,
        prevEnd: Long,
    ): Long {
        var s = pos - 1
        if (s < 0 || s + 1 >= validEnd) return prevEnd
        if (!isWantedUtf16(readUtf16(buf, s, bigEndian))) return prevEnd

        val minStart = (pos - 1 - MAX_STRING_BYTES * 2).coerceAtLeast(0)
        while (s - 2 >= minStart && isWantedUtf16(readUtf16(buf, s - 2, bigEndian))) {
            s -= 2
        }

        var e = s
        var chars = 0
        var cjk = 0
        val maxEnd = minOf(validEnd - 1, s + MAX_STRING_BYTES * 2)
        while (e < maxEnd) {
            val unit = readUtf16(buf, e, bigEndian)
            if (!isWantedUtf16(unit)) break
            chars++
            if (isCjk(unit)) cjk++
            e += 2
        }

        if (e <= pos || chars < MIN_UTF16 || cjk < 2) return prevEnd
        val out = CharArray(chars)
        var idx = s
        for (i in 0 until chars) {
            out[i] = readUtf16(buf, idx, bigEndian).toChar()
            idx += 2
        }
        val text = String(out)
        LlmSignatures.scan(text, bufBaseOffset + s, includeSensitive).forEach(collector::add)
        return bufBaseOffset + e
    }

    private fun findUtf8Lead(buf: ByteArray, contIdx: Int): Int {
        var i = contIdx - 1
        var conts = 1
        while (i >= 0 && conts <= 3) {
            val b = buf[i].toInt() and 0xFF
            if ((b and 0xC0) == 0x80) {
                conts++
                i--
            } else {
                val len = utf8SeqLen(b)
                return if (len == conts + 1) i else -1
            }
        }
        return -1
    }

    private fun isAsciiPrintable(b: Int): Boolean = b == 0x09 || b in 0x20..0x7E

    private fun utf8SeqLen(b: Int): Int = when (b) {
        in 0xC2..0xDF -> 2
        in 0xE0..0xEF -> 3
        in 0xF0..0xF4 -> 4
        else -> 0
    }

    private fun readUtf16(buf: ByteArray, offset: Int, bigEndian: Boolean): Int {
        val b0 = buf[offset].toInt() and 0xFF
        val b1 = buf[offset + 1].toInt() and 0xFF
        return if (bigEndian) (b0 shl 8) or b1 else b0 or (b1 shl 8)
    }

    private fun isWantedUtf16(unit: Int): Boolean =
        unit == 0x09 || unit in 0x20..0x7E || isCjk(unit)

    private fun isCjk(unit: Int): Boolean =
        unit in 0x4E00..0x9FFF || unit in 0x3000..0x303F || unit in 0xFF00..0xFFEF

    private class SignalCollector {
        private val seen = HashSet<String>()
        private val perKind = HashMap<SignalKind, Int>()
        private val signals = ArrayList<BinarySignal>()

        fun add(signal: BinarySignal) {
            val key = "${signal.kind}|${signal.pattern}"
            if (!seen.add(key)) return
            val count = perKind.getOrDefault(signal.kind, 0)
            if (count >= MAX_PER_KIND) return
            perKind[signal.kind] = count + 1
            signals += signal
        }

        fun result(): List<BinarySignal> = signals.sortedWith(compareBy({ it.kind.ordinal }, { it.offset ?: 0L }))
    }
}
