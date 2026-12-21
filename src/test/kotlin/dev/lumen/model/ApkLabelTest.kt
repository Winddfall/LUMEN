package dev.lumen.model

import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class ApkLabelTest {
    @Test
    fun `a missing file yields null instead of throwing`() {
        assertNull(ApkLabel.read(File("/nonexistent/app.apk")))
    }

    @Test
    fun `a zip without a manifest yields null`() {
        assertNull(readApk("classes.dex" to byteArrayOf(1, 2, 3)))
    }

    @Test
    fun `a literal label works without a resource table`() {
        assertEquals("示例", readApk("AndroidManifest.xml" to manifest("示例")))
    }

    @Test
    fun `the APK reader resolves a high index in a large string pool`() {
        val resources = table("en" to "Example", "" to "示例", unused = 248_365)
        assertEquals("示例", readApk("AndroidManifest.xml" to manifest(), "resources.arsc" to resources))
    }

    @Test
    fun `sparse entries match by resource ID even when it exceeds the entry count`() {
        val resources = table("" to "示例", typeFlags = 1)
        assertEquals("示例", ApkLabel.read(manifest(entry = 7), resources))
        assertNull(ApkLabel.read(manifest(entry = 0), resources))
    }

    @Test
    fun `16-bit offsets skip absent entries and address values in four-byte units`() {
        val resources = table("" to "示例", typeFlags = 2)
        assertNull(ApkLabel.read(manifest(entry = 0), resources))
        assertEquals("示例", ApkLabel.read(manifest(entry = 1), resources))
    }

    @Test
    fun `UTF-16 labels decode but a length beyond the pool is rejected`() {
        val resources = table("" to "示例", utf16 = true)
        assertEquals("示例", ApkLabel.read(manifest(), resources))
        val buffer = ByteBuffer.wrap(resources).order(ByteOrder.LITTLE_ENDIAN)
        val start = 12 + buffer.getInt(12 + 20)
        buffer.putInt(start, -1) // Two 0xffff words encode a length of Int.MAX_VALUE.
        assertNull(ApkLabel.read(manifest(), resources))
    }

    @Test
    fun `Chinese prefers simplified over generic and traditional labels regardless of chunk order`() {
        for (locale in listOf("zh-CN", "zh-Hans")) {
            val labels = arrayOf("" to "Default", "zh-TW" to "繁體", "zh" to "通用", locale to "简体")
            for (resources in listOf(table(*labels), table(*labels.reversedArray()))) {
                assertEquals("简体", ApkLabel.read(manifest(), resources, preferChinese = true))
                assertEquals("Default", ApkLabel.read(manifest(), resources, preferChinese = false))
            }
        }
    }

    @Test
    fun `Chinese falls back through generic Chinese and traditional Chinese to the default`() {
        fun label(vararg names: Pair<String, String>) =
            ApkLabel.read(manifest(), table("" to "Default", *names), preferChinese = true)

        assertEquals("通用", label("zh-Hant" to "繁體", "zh" to "通用"))
        assertEquals("繁體", label("zh-TW" to "繁體"))
        assertEquals("Default", label("en" to "English"))
    }

    @Test
    fun `truncated chunks and invalid string offsets yield null`() {
        val xml = manifest()
        val resources = table("" to "示例")
        assertNull(ApkLabel.read(xml.copyOf(xml.size - 1), resources, preferChinese = true))
        assertNull(ApkLabel.read(xml, resources.copyOf(resources.size - 1), preferChinese = true))
        // The first global string offset follows the table and string pool headers.
        ByteBuffer.wrap(resources).order(ByteOrder.LITTLE_ENDIAN).putInt(12 + 28, Int.MAX_VALUE)
        assertNull(ApkLabel.read(xml, resources, preferChinese = true))
    }

    private fun readApk(vararg entries: Pair<String, ByteArray>): String? {
        val file = Files.createTempFile("lumen-label-", ".apk").toFile()
        try {
            ZipOutputStream(file.outputStream()).use { zip ->
                for ((name, bytes) in entries) {
                    zip.putNextEntry(ZipEntry(name))
                    zip.write(bytes)
                    zip.closeEntry()
                }
            }
            return ApkLabel.read(file)
        } finally {
            file.delete()
        }
    }

    // One AXML application with a literal label or a reference to package 0x7f, type 1.
    private fun manifest(literal: String? = null, entry: Int = 0): ByteArray {
        val strings = stringPool(listOfNotNull("application", "label", literal))
        val application = chunk(0x0102, 16, 56) {
            putInt(16, -1)
            putInt(20, 0)
            putShort(24, 20)
            putShort(26, 20)
            putShort(28, 1)
            position(36)
            putInt(-1).putInt(1).putInt(-1)
            putShort(8).put(0).put((if (literal == null) 1 else 3).toByte())
            putInt(if (literal == null) 0x7f010000 + entry else 2)
        }
        return chunk(3, 8, 8 + strings.size + application.size) { put(strings).put(application) }
    }

    private fun table(
        vararg names: Pair<String, String>,
        unused: Int = 0,
        typeFlags: Int = 0,
        utf16: Boolean = false,
    ): ByteArray {
        val strings = stringPool(names.map { it.second }, unused, utf16)
        val types = names.mapIndexed { i, (locale, _) ->
            chunk(0x0201, 84, 108) {
                put(8, 1)
                put(9, typeFlags.toByte())
                putInt(12, if (typeFlags == 2) 2 else 1)
                putInt(16, 88)
                putInt(20, 64) // ResTable_config
                position(28)
                put(locale.substringBefore('-').toByteArray())
                val qualifier = locale.substringAfter('-', "")
                position(if (qualifier.length == 4) 56 else 30) // Script or region
                put(qualifier.toByteArray())
                // All formats locate the value four bytes after entriesStart.
                when (typeFlags) {
                    1 -> putShort(84, 7).putShort(86, 1) // Sparse: ID 7, offset 1
                    2 -> putShort(84, -1).putShort(86, 1) // Offset16: absent, offset 1
                    else -> putInt(84, 4)
                }
                position(92)
                putShort(8).putShort(0).putInt(0) // ResTable_entry
                putShort(8).put(0).put(3).putInt(unused + i) // TYPE_STRING
            }
        }
        val pkg = chunk(0x0200, 288, 288 + types.sumOf { it.size }) {
            putInt(0x7f)
            position(288)
            types.forEach { put(it) }
        }
        return chunk(2, 12, 12 + strings.size + pkg.size) { putInt(1).put(strings).put(pkg) }
    }

    private fun stringPool(texts: List<String>, unused: Int = 0, utf16: Boolean = false): ByteArray {
        val count = unused + texts.size
        val start = 28 + count * 4
        val data = texts.map { text ->
            if (utf16) {
                byteArrayOf(text.length.toByte(), 0) + text.toByteArray(Charsets.UTF_16LE) + byteArrayOf(0, 0)
            } else {
                val utf8 = text.toByteArray()
                byteArrayOf(text.length.toByte(), utf8.size.toByte()) + utf8 + 0.toByte()
            }
        }
        val alignedSize = (start + data.sumOf { it.size } + 3) and -4
        return chunk(1, 28, alignedSize) {
            putInt(count).putInt(0).putInt(if (utf16) 0 else 0x100).putInt(start).putInt(0)
            position(start) // Unused offsets stay zero and share the first string.
            data.forEachIndexed { i, bytes ->
                putInt(28 + (unused + i) * 4, position() - start)
                put(bytes)
            }
        }
    }

    private fun chunk(type: Int, header: Int, size: Int, write: ByteBuffer.() -> Unit): ByteArray {
        val out = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN)
        out.putShort(type.toShort()).putShort(header.toShort()).putInt(size)
        out.write()
        return out.array()
    }
}
