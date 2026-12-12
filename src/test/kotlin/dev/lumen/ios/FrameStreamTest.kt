package dev.lumen.ios

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

class FrameStreamTest {
    private val nonce = "abc123"

    @Test
    fun `frames survive content that contains partial end markers`() {
        val tricky = "x\n#LUMEN-END-abc12\n#LUMEN-END-abc1234\n\n#LUMEN-ENDy".toByteArray()
        val binary = ByteArray(300) { (it * 37).toByte() }
        val stream = ByteArrayOutputStream().apply {
            write("#LUMEN-LS-$nonce\tDATA\t42\t/var/a b/c.json\n".toByteArray())
            write("\n#LUMEN-MISS-$nonce\t/locked\n".toByteArray())
            frame("FULL", "/one", tricky)
            frame("HEAD", "/two", binary)
            frame("FULL", "/empty", ByteArray(0))
            write("\n#LUMEN-INFO-$nonce\tDONE\n".toByteArray())
        }.toByteArray()

        val listed = mutableListOf<String>()
        val missing = mutableListOf<String>()
        val frames = linkedMapOf<String, ByteArray>()
        var done = false
        FrameStream(ByteArrayInputStream(stream), nonce).forEach(
            onList = { container, size, path -> listed += "$container|$size|$path" },
            onMissing = { missing += it },
            onInfo = { if (it == "DONE") done = true },
        ) { header, content -> frames[header.path] = content.readBytes() }

        assertEquals(listOf("DATA|42|/var/a b/c.json"), listed)
        assertEquals(listOf("/locked"), missing)
        assertContentEquals(tricky, frames.getValue("/one"))
        assertContentEquals(binary, frames.getValue("/two"))
        assertContentEquals(ByteArray(0), frames.getValue("/empty"))
        assertEquals(true, done)
    }

    @Test
    fun `consumer that stops early does not desynchronise the stream`() {
        val stream = ByteArrayOutputStream().apply {
            frame("FULL", "/big", ByteArray(100_000) { 1 })
            frame("FULL", "/next", "ok".toByteArray())
        }.toByteArray()
        val seen = mutableMapOf<String, Int>()
        FrameStream(ByteArrayInputStream(stream), nonce).forEach { header, content ->
            seen[header.path] = content.readNBytes(10).size
        }
        assertEquals(mapOf("/big" to 10, "/next" to 2), seen)
    }

    private fun ByteArrayOutputStream.frame(mode: String, path: String, body: ByteArray) {
        write("\n#LUMEN-FILE-$nonce\t$mode\tDATA\t${body.size}\t$path\n".toByteArray())
        write(body)
        write("\n#LUMEN-END-$nonce\n".toByteArray())
    }
}
