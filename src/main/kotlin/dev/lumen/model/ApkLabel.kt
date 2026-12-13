package dev.lumen.model

import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipFile

/**
 * Reads an APK's display name (android:label) without any external tooling.
 *
 * Two binary formats are involved: the manifest is compiled AXML, and the label is usually
 * a reference into resources.arsc. Both are parsed read-only; anything malformed yields null
 * so a scan never fails just because a label could not be read.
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

    fun read(apk: File): String? = try {
        ZipFile(apk).use(::read)
    } catch (_: Exception) {
        null
    }

    fun read(zip: ZipFile): String? = try {
        val manifest = zip.getEntry("AndroidManifest.xml") ?: return null
        val axml = zip.getInputStream(manifest).readBytes()
        val label = manifestLabel(axml) ?: return null
        when {
            label.text != null -> label.text
            label.resourceId != 0 -> zip.getEntry("resources.arsc")?.let { entry ->
                resolveString(zip.getInputStream(entry).readBytes(), label.resourceId)
            }
            else -> null
        }?.trim()?.takeIf { it.isNotEmpty() }
    } catch (_: Exception) {
        null
    }

    fun read(manifestBytes: ByteArray, arscBytes: ByteArray?): String? = try {
        val label = manifestLabel(manifestBytes) ?: return null
        when {
            label.text != null -> label.text
            label.resourceId != 0 && arscBytes != null -> resolveString(arscBytes, label.resourceId)
            else -> null
        }?.trim()?.takeIf { it.isNotEmpty() }
    } catch (_: Exception) {
        null
    }

    private data class LabelAttr(val text: String?, val resourceId: Int)

    private fun manifestLabel(data: ByteArray): LabelAttr? {
        val buffer = data.asBuffer()
        if (buffer.shortAt(0) != RES_XML.toShort()) return null
        var offset = buffer.u16(2)
        val strings = mutableListOf<String?>()
        var label: LabelAttr? = null
        while (offset + 8 <= data.size) {
            val type = buffer.u16(offset)
            val headerSize = buffer.u16(offset + 2)
            val size = buffer.i32(offset + 4)
            if (size <= 0 || offset + size > data.size) break
            when (type) {
                RES_STRING_POOL -> if (strings.isEmpty()) strings.addAll(readStringPool(buffer, offset))
                RES_XML_START_ELEMENT -> {
                    val nameIndex = buffer.i32(offset + headerSize + 4)
                    if (strings.getOrNull(nameIndex) == "application") {
                        label = applicationLabel(buffer, offset, headerSize, strings)
                    }
                }
            }
            offset += size
        }
        return label
    }

    private fun applicationLabel(
        buffer: ByteBuffer,
        chunkStart: Int,
        headerSize: Int,
        strings: List<String?>,
    ): LabelAttr? {
        val ext = chunkStart + headerSize
        val attributeStart = buffer.u16(ext + 8)
        val attributeSize = buffer.u16(ext + 10).takeIf { it >= 20 } ?: 20
        val count = buffer.u16(ext + 12)
        var attr = ext + attributeStart
        repeat(count) {
            val name = strings.getOrNull(buffer.i32(attr + 4))
            if (name == "label") {
                val raw = buffer.i32(attr + 8)
                if (raw >= 0) return LabelAttr(strings.getOrNull(raw), 0)
                val dataType = buffer.get(attr + 15).toInt() and 0xFF
                val value = buffer.i32(attr + 16)
                return when (dataType) {
                    TYPE_STRING -> LabelAttr(strings.getOrNull(value), 0)
                    TYPE_REFERENCE -> LabelAttr(null, value)
                    else -> null
                }
            }
            attr += attributeSize
        }
        return null
    }

    private fun resolveString(data: ByteArray, resourceId: Int): String? {
        val buffer = data.asBuffer()
        if (buffer.shortAt(0) != RES_TABLE.toShort()) return null
        val packageId = (resourceId ushr 24) and 0xFF
        val typeId = (resourceId ushr 16) and 0xFF
        val entryId = resourceId and 0xFFFF

        var offset = buffer.u16(2)
        var global: List<String?> = emptyList()
        while (offset + 8 <= data.size) {
            val type = buffer.u16(offset)
            val headerSize = buffer.u16(offset + 2)
            val size = buffer.i32(offset + 4)
            if (size <= 0 || offset + size > data.size) break
            when (type) {
                RES_STRING_POOL -> if (global.isEmpty()) global = readStringPool(buffer, offset)
                RES_TABLE_PACKAGE -> {
                    val id = buffer.i32(offset + 8)
                    if (id == packageId) {
                        return resolveInPackage(buffer, offset, headerSize, typeId, entryId, global)
                    }
                }
            }
            offset += size
        }
        return null
    }

    private fun resolveInPackage(
        buffer: ByteBuffer,
        packageStart: Int,
        packageHeader: Int,
        typeId: Int,
        entryId: Int,
        global: List<String?>,
    ): String? {
        var offset = packageStart + packageHeader
        val end = packageStart + buffer.i32(packageStart + 4)
        var best: Pair<Int, String>? = null
        while (offset + 8 <= end) {
            val type = buffer.u16(offset)
            val headerSize = buffer.u16(offset + 2)
            val size = buffer.i32(offset + 4)
            if (size <= 0 || offset + size > end) break
            if (type == RES_TABLE_TYPE_TYPE && buffer.get(offset + 8).toInt() == typeId) {
                val entryCount = buffer.i32(offset + 12)
                if (entryId < entryCount) {
                    val entryOffset = buffer.i32(offset + headerSize + entryId * 4)
                    if (entryOffset != -1) {
                        val entry = offset + buffer.i32(offset + 16) + entryOffset
                        val entrySize = buffer.u16(entry)
                        val flags = buffer.u16(entry + 2)
                        if (flags and FLAG_COMPLEX == 0) {
                            val valueAt = entry + entrySize
                            val dataType = buffer.get(valueAt + 3).toInt() and 0xFF
                            val value = buffer.i32(valueAt + 4)
                            if (dataType == TYPE_STRING) {
                                val score = configScore(buffer, offset + 20)
                                val text = global.getOrNull(value)
                                if (text != null && (best == null || score > best.first)) best = score to text
                            }
                        }
                    }
                }
            }
            offset += size
        }
        return best?.second
    }

    /** Prefers the default configuration, then Chinese, then anything else. */
    private fun configScore(buffer: ByteBuffer, config: Int): Int {
        val size = buffer.i32(config)
        if (size <= 4) return 100
        val language = buffer.get(config + 8).toInt().toChar() to buffer.get(config + 9).toInt().toChar()
        return when {
            language.first == '\u0000' && language.second == '\u0000' -> 100
            language.first == 'z' && language.second == 'h' -> 80
            else -> 10
        }
    }

    private fun readStringPool(buffer: ByteBuffer, start: Int): List<String?> {
        val count = buffer.i32(start + 8)
        val flags = buffer.i32(start + 16)
        val stringsStart = buffer.i32(start + 20)
        if (count < 0 || count > 200_000) return emptyList()
        val utf8 = flags and 0x100 != 0
        val pool = ArrayList<String?>(count)
        repeat(count) { i ->
            val offset = buffer.i32(start + buffer.u16(start + 2) + i * 4)
            pool += if (utf8) utf8At(buffer, start + stringsStart + offset) else utf16At(buffer, start + stringsStart + offset)
        }
        return pool
    }

    private fun utf8At(buffer: ByteBuffer, at: Int): String? = try {
        var pos = at
        val first = buffer.get(pos).toInt() and 0xFF
        val chars = if (first and 0x80 != 0) {
            pos += 2
            ((first and 0x7F) shl 8) or (buffer.get(pos - 1).toInt() and 0xFF)
        } else {
            pos += 1
            first
        }
        val firstByte = buffer.get(pos).toInt() and 0xFF
        val bytes = if (firstByte and 0x80 != 0) {
            pos += 2
            ((firstByte and 0x7F) shl 8) or (buffer.get(pos - 1).toInt() and 0xFF)
        } else {
            pos += 1
            firstByte
        }
        if (chars < 0 || bytes < 0) return null
        val raw = ByteArray(bytes)
        for (i in 0 until bytes) raw[i] = buffer.get(pos + i)
        String(raw, Charsets.UTF_8)
    } catch (_: Exception) {
        null
    }

    private fun utf16At(buffer: ByteBuffer, at: Int): String? = try {
        var pos = at
        val first = buffer.u16(pos)
        val length = if (first and 0x8000 != 0) {
            pos += 4
            ((first and 0x7FFF) shl 16) or buffer.u16(pos - 2)
        } else {
            pos += 2
            first
        }
        if (length < 0) return null
        val chars = CharArray(length)
        for (i in 0 until length) chars[i] = buffer.shortAt(pos + i * 2).toInt().toChar()
        String(chars)
    } catch (_: Exception) {
        null
    }

    private fun ByteArray.asBuffer(): ByteBuffer = ByteBuffer.wrap(this).order(ByteOrder.LITTLE_ENDIAN)

    private fun ByteBuffer.u16(at: Int): Int = getShort(at).toInt() and 0xFFFF
    private fun ByteBuffer.shortAt(at: Int): Short = getShort(at)
    private fun ByteBuffer.i32(at: Int): Int = getInt(at)
}
