package dev.lumen.model

/**
 * Lists entry names from the central directory of a ZIP file, given only
 * its tail (or the whole file). Nothing is decompressed.
 */
object ZipDirectory {
    data class Entry(val name: String, val compressedSize: Long, val size: Long)

    fun entries(tail: ByteArray, limit: Int = 5_000): List<Entry> {
        val eocd = findLast(tail, 0x06054b50) ?: return scanCentralHeaders(tail, 0, limit)
        val count = u16(tail, eocd + 10)
        val cdSize = u32(tail, eocd + 12)
        val start = (eocd - cdSize).toInt()
        return if (start >= 0) {
            scanCentralHeaders(tail, start, minOf(limit, count.coerceAtLeast(1)))
        } else {
            // Central directory larger than the fetched tail: read what we have.
            scanCentralHeaders(tail, 0, limit)
        }
    }

    private fun scanCentralHeaders(data: ByteArray, from: Int, limit: Int): List<Entry> {
        val result = mutableListOf<Entry>()
        var index = from
        while (index + 46 <= data.size && result.size < limit) {
            if (u32(data, index) != 0x02014b50L) {
                index++
                continue
            }
            val compressed = u32(data, index + 20)
            val size = u32(data, index + 24)
            val nameLength = u16(data, index + 28)
            val extraLength = u16(data, index + 30)
            val commentLength = u16(data, index + 32)
            val nameStart = index + 46
            if (nameStart + nameLength > data.size) break
            result += Entry(String(data, nameStart, nameLength, Charsets.UTF_8), compressed, size)
            index = nameStart + nameLength + extraLength + commentLength
        }
        return result
    }

    private fun findLast(data: ByteArray, signature: Long): Int? {
        for (index in data.size - 22 downTo 0) if (u32(data, index) == signature) return index
        return null
    }

    private fun u16(data: ByteArray, at: Int): Int =
        (data[at].toInt() and 0xFF) or ((data[at + 1].toInt() and 0xFF) shl 8)

    private fun u32(data: ByteArray, at: Int): Long =
        (u16(data, at).toLong()) or (u16(data, at + 2).toLong() shl 16)
}
