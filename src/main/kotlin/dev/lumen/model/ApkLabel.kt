package dev.lumen.model

import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Locale
import java.util.zip.ZipFile

/**
 * Reads android:label from compiled AXML and resolves its resource in resources.arsc.
 * A malformed label must never prevent the rest of the APK from being scanned.
 */
object ApkLabel {
    private const val RES_STRING_POOL = 0x0001
    private const val RES_TABLE = 0x0002
    private const val RES_TABLE_PACKAGE = 0x0200
    private const val RES_TABLE_TYPE_TYPE = 0x0201
    private const val RES_XML = 0x0003
    private const val RES_XML_START_ELEMENT = 0x0102
    private const val TYPE_REFERENCE = 0x01
    private const val TYPE_STRING = 0x03
    private const val FLAG_COMPLEX = 0x0001
    private const val FLAG_SPARSE = 0x01
    private const val FLAG_OFFSET16 = 0x02

    internal val preferChinese: Boolean get() = Locale.getDefault().language == "zh"

    fun read(apk: File): String? = try {
        ZipFile(apk).use(::read)
    } catch (_: Exception) {
        null
    }

    fun read(zip: ZipFile): String? = readLabel(
        manifest = { zip.readEntry("AndroidManifest.xml") },
        resources = { zip.readEntry("resources.arsc") },
        preferChinese = preferChinese,
    )

    fun read(manifestBytes: ByteArray, arscBytes: ByteArray?, preferChinese: Boolean = this.preferChinese): String? =
        readLabel({ manifestBytes }, { arscBytes }, preferChinese)

    private fun ZipFile.readEntry(name: String): ByteArray? {
        val entry = getEntry(name) ?: return null
        return getInputStream(entry).use { it.readBytes() }
    }

    private inline fun readLabel(
        manifest: () -> ByteArray?,
        resources: () -> ByteArray?,
        preferChinese: Boolean,
    ): String? = try {
        val label = manifestLabel(manifest() ?: return null) ?: return null
        val text = label.text ?: resolveString(resources() ?: return null, label.resourceId, preferChinese)
        text?.trim()?.takeIf { it.isNotEmpty() }
    } catch (_: Exception) {
        null
    }

    private data class LabelAttr(val text: String?, val resourceId: Int = 0)

    private fun manifestLabel(data: ByteArray): LabelAttr? {
        val xml = data.root(RES_XML)
        var strings: StringPool? = null
        xml.forEachChunk { type, chunk ->
            when (type) {
                RES_STRING_POOL -> strings = StringPool(chunk)
                RES_XML_START_ELEMENT -> {
                    val pool = strings ?: return null
                    val ext = chunk.u16(2)
                    if (pool[chunk.getInt(ext + 4)] == "application") {
                        return applicationLabel(chunk, ext, pool)
                    }
                }
            }
        }
        return null
    }

    private fun applicationLabel(buffer: ByteBuffer, ext: Int, strings: StringPool): LabelAttr? {
        var attr = ext + buffer.u16(ext + 8)
        val attributeSize = buffer.u16(ext + 10)
        if (attributeSize < 20) return null
        repeat(buffer.u16(ext + 12)) {
            if (strings[buffer.getInt(attr + 4)] == "label") {
                val value = buffer.getInt(attr + 16)
                return when (buffer.u8(attr + 15)) {
                    TYPE_REFERENCE -> LabelAttr(null, value)
                    TYPE_STRING -> LabelAttr(strings[value])
                    else -> strings[buffer.getInt(attr + 8)]?.let { LabelAttr(it) }
                }
            }
            attr += attributeSize
        }
        return null
    }

    private fun resolveString(data: ByteArray, resourceId: Int, preferChinese: Boolean): String? {
        val table = data.root(RES_TABLE)
        val packageId = resourceId ushr 24
        val typeId = (resourceId ushr 16) and 0xFF
        val entryId = resourceId and 0xFFFF
        var global: StringPool? = null
        table.forEachChunk { type, chunk ->
            when (type) {
                RES_STRING_POOL -> global = StringPool(chunk)
                RES_TABLE_PACKAGE -> if (chunk.getInt(8) == packageId) {
                    val pool = global ?: return null
                    var best: String? = null
                    var bestScore = -1
                    chunk.forEachChunk config@{ kind, config ->
                        if (kind != RES_TABLE_TYPE_TYPE || config.u16(2) < 24 || config.u8(8) != typeId) return@config
                        if (config.getInt(20) !in 4..(config.u16(2) - 20)) return@config
                        val score = configScore(config, preferChinese)
                        if (score <= bestScore) return@config
                        val index = config.stringIndex(entryId) ?: return@config
                        val text = pool[index]?.takeIf { it.isNotBlank() } ?: return@config
                        best = text
                        bestScore = score
                    }
                    return best
                }
            }
        }
        return null
    }

    /** ResTable_type stores either dense offsets or sorted (entry ID, offset / 4) pairs. */
    private fun ByteBuffer.stringIndex(entryId: Int): Int? {
        val header = u16(2)
        val flags = u8(9)
        val count = getInt(12)
        val start = getInt(16)
        if (start !in header..limit()) return null
        val offset = when {
            flags and FLAG_SPARSE != 0 -> {
                if (count !in 0..(start - header) / 4) return null
                var low = 0
                var high = count
                while (low < high) {
                    val mid = (low + high) ushr 1
                    if (u16(header + mid * 4) < entryId) low = mid + 1 else high = mid
                }
                if (low == count || u16(header + low * 4) != entryId) return null
                u16(header + low * 4 + 2) * 4
            }
            entryId >= count -> return null
            flags and FLAG_OFFSET16 != 0 -> {
                if (count > (start - header) / 2) return null
                val units = u16(header + entryId * 2)
                if (units == 0xffff) return null
                units * 4
            }
            else -> {
                if (count > (start - header) / 4) return null
                getInt(header + entryId * 4)
            }
        }
        if (offset !in 0..(limit() - start - 8)) return null
        val entry = start + offset
        if (u16(entry + 2) and FLAG_COMPLEX != 0) return null
        val size = u16(entry)
        if (size !in 8..(limit() - entry - 8)) return null
        val value = entry + size
        return if (u8(value + 3) == TYPE_STRING) getInt(value + 4) else null
    }

    private fun configScore(chunk: ByteBuffer, preferChinese: Boolean): Int {
        // ResTable_config starts at byte 20. Older configurations have no script field.
        val size = chunk.getInt(20)
        val language = if (size >= 12) chunk.ascii(28, 2) else ""
        if (language.isEmpty()) return if (preferChinese) 1 else 6
        if (language != "zh") return 0
        val region = chunk.ascii(30, 2)
        val script = if (size >= 40) chunk.ascii(56, 4) else ""
        return when {
            script == "Hant" -> 2
            script == "Hans" || region == "CN" -> 5
            region == "SG" -> 4
            region == "TW" || region == "HK" || region == "MO" -> 2
            else -> 3
        }
    }

    /** Keep the offset table in place. Large APKs can have hundreds of thousands of strings. */
    private class StringPool(private val data: ByteBuffer) {
        private val header = data.u16(2)
        private val count = data.getInt(8)
        private val utf8 = data.getInt(16) and 0x100 != 0
        private val start = data.getInt(20)
        private val end = data.getInt(24).takeUnless { it == 0 } ?: data.limit()

        init {
            require(header >= 28 && start in header..data.limit() && end in start..data.limit())
            require(count in 0..(start - header) / 4)
        }

        operator fun get(index: Int): String? {
            if (index !in 0 until count) return null
            val offset = data.getInt(header + index * 4)
            if (offset !in 0 until end - start) return null
            var pos = start + offset
            val bytes: Int
            if (utf8) {
                // The UTF-16 character count precedes the encoded byte count.
                pos += if (data.u8(pos) and 0x80 != 0) 2 else 1
                if (pos >= end) return null
                val first = data.u8(pos++)
                bytes = if (first < 0x80) first else ((first and 0x7f) shl 8) or data.u8(pos++)
                if (bytes >= end - pos || data.u8(pos + bytes) != 0) return null
            } else {
                val first = data.u16(pos)
                pos += 2
                val chars = if (first < 0x8000) first else {
                    val length = ((first and 0x7fff) shl 16) or data.u16(pos)
                    pos += 2
                    length
                }
                if (end - pos < 2 || chars > (end - pos - 2) / 2) return null
                bytes = chars * 2
                if (data.u16(pos + bytes) != 0) return null
            }
            return String(data.array(), data.arrayOffset() + pos, bytes, if (utf8) Charsets.UTF_8 else Charsets.UTF_16LE)
        }
    }

    private fun ByteArray.root(type: Int): ByteBuffer {
        val buffer = ByteBuffer.wrap(this).order(ByteOrder.LITTLE_ENDIAN)
        require(buffer.u16(0) == type)
        return buffer.chunkAt(0)
    }

    private fun ByteBuffer.chunkAt(offset: Int): ByteBuffer {
        val size = getInt(offset + 4)
        require(u16(offset + 2) in 8..size && size <= limit() - offset)
        return slice(offset, size).order(ByteOrder.LITTLE_ENDIAN)
    }

    private inline fun ByteBuffer.forEachChunk(action: (Int, ByteBuffer) -> Unit) {
        var offset = u16(2)
        while (offset <= limit() - 8) {
            val child = chunkAt(offset)
            action(child.u16(0), child)
            offset += child.limit()
        }
    }

    private fun ByteBuffer.ascii(at: Int, length: Int) =
        String(array(), arrayOffset() + at, length, Charsets.US_ASCII).trimEnd('\u0000')

    private fun ByteBuffer.u8(at: Int): Int = get(at).toInt() and 0xFF
    private fun ByteBuffer.u16(at: Int): Int = getShort(at).toInt() and 0xFFFF
}
